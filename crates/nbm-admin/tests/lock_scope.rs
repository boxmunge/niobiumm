#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! One realm's slow work never delays a member op on another realm: member ops take only
//! their own realm's lock.
//! Recovery and the tick take the configuration lock only where they need it.
mod common;
use common::tick::{call, ctx_for, Moving, USER};
use common::views::two_realms;
use common::{rid, NOW, SHOP};
use nbm_admin::recover_realm;
use nbm_admin::tick::run_tick_once;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_op_on_one_realm_does_not_wait_for_another_realms_lock() {
    let (env, _signer) = two_realms().await;
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    // Shop's lock is held, as by a long flush; an op on shop queues behind it.
    let busy = ctx.locks.lock(&rid(SHOP)).await;
    let queued = {
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            call(
                &ctx,
                "member.disable",
                json!({"realm": "shop", "user_id": USER}),
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!queued.is_finished());
    let other = tokio::time::timeout(
        Duration::from_secs(10),
        call(
            &ctx,
            "member.disable",
            json!({"realm": "blog", "user_id": USER}),
        ),
    )
    .await;
    assert!(other.is_ok(), "the op on blog waited for shop's lock");
    drop(busy);
    queued.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_of_a_realm_without_an_intent_takes_no_lock() {
    let (env, _signer) = two_realms().await;
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    // Shop's lock is held, as by a long flush; the tick's recovery call does not wait for it.
    let busy = ctx.locks.lock(&rid(SHOP)).await;
    let r = tokio::time::timeout(Duration::from_secs(5), recover_realm(&ctx, rid(SHOP))).await;
    assert!(matches!(r, Ok(None)), "recovery waited for shop's lock");
    drop(busy);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tick_refreshes_the_registry_under_the_configuration_lock() {
    let (env, _signer) = two_realms().await;
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    let held = ctx.config_lock.lock().await;
    let tick = {
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move { run_tick_once(&ctx).await })
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !tick.is_finished(),
        "the tick refreshed the registry without the lock"
    );
    drop(held);
    tokio::time::timeout(Duration::from_secs(30), tick)
        .await
        .unwrap()
        .unwrap();
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! One realm's slow work never delays a member op on another realm: member ops take only
//! their own realm's lock.
mod common;
use common::tick::{call, ctx_for, Moving, USER};
use common::views::two_realms;
use common::{rid, NOW, SHOP};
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

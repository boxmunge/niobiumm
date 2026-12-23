#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The tick retries a realm's unresolved intent, so an intent left open by an ordinary
//! failure finishes without a restart.
mod common;
use common::apply::*;
use common::crash::{arm, assert_consistent, disarm, SERIAL};
use common::tick::*;
use common::{rid, Env};
use nbm_admin::tick::run_tick_once;
use serde_json::json;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn tick_finishes_an_unresolved_intent_and_lifts_the_conflict() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy = Env::new();
    let fired = arm("keys_rotate.config", &l.env, &copy);
    ok(
        "keys.rotate",
        &l.admin.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    // The copy's signer is down while recovery first runs: the intent stays open.
    let (_signer, rt) = copy.start_killable_signer().await;
    let ctx = ctx_for(&copy, Moving::at(common::NOW)).await;
    rt.shutdown_background();
    let report = nbm_admin::recover_all(&ctx).await.unwrap();
    assert_eq!(report.recovered.len(), 1);
    assert!(copy.lib(&format!("witness/{id}.intent")).exists());
    let r = call(&ctx, "keys.rotate", json!({"realm": "shop"})).await;
    assert_eq!(refused(&r).0, "conflict");
    // The signer is back: the next tick finishes the operation.
    let _signer = copy.start_signer().await;
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.recovered, vec![rid(&id)], "{report:?}");
    assert_consistent(&copy, &id);
    assert!(!copy.lib(&format!("witness/{id}.intent")).exists());
    ok(
        "keys.rotate",
        &call(&ctx, "keys.rotate", json!({"realm": "shop"})).await,
    );
}

/// Sets the intent record's modification time `secs` into the past.
fn age_intent(env: &Env, id: &str, secs: u64) {
    let f = std::fs::File::options()
        .write(true)
        .open(env.lib(&format!("witness/{id}.intent")))
        .unwrap();
    let then = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(secs))
        .unwrap();
    f.set_modified(then).unwrap();
}

#[tokio::test]
async fn the_recovery_retry_finishes_an_interrupted_intent_between_ticks() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy = Env::new();
    let fired = arm("keys_rotate.config", &l.env, &copy);
    ok(
        "keys.rotate",
        &l.admin.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    let (_signer, rt) = copy.start_killable_signer().await;
    let ctx = ctx_for(&copy, Moving::at(common::NOW)).await;
    rt.shutdown_background();
    nbm_admin::recover_all(&ctx).await.unwrap();
    let intent = copy.lib(&format!("witness/{id}.intent"));
    assert!(intent.exists());
    let _signer = copy.start_signer().await;
    // A record a running op could still own is left alone.
    let mut backoff = nbm_admin::tick::RetryBackoff::default();
    age_intent(&copy, &id, 1);
    nbm_admin::tick::retry_stale_intents(&ctx, &mut backoff).await;
    assert!(intent.exists(), "a fresh record waits");
    // Once it has stood for longer, the retry finishes it without a tick.
    age_intent(&copy, &id, 120);
    nbm_admin::tick::retry_stale_intents(&ctx, &mut backoff).await;
    assert!(!intent.exists());
    assert_consistent(&copy, &id);
}

/// A retry that keeps failing the same way (here, the signer is down) backs off: the pass
/// after a repeated failure leaves the realm alone and doesn't wait for the configuration
/// lock.
#[tokio::test]
async fn the_recovery_retry_backs_off_after_the_same_failure() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy = Env::new();
    let fired = arm("keys_rotate.config", &l.env, &copy);
    ok(
        "keys.rotate",
        &l.admin.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    let (_signer, rt) = copy.start_killable_signer().await;
    let ctx = ctx_for(&copy, Moving::at(common::NOW)).await;
    rt.shutdown_background();
    let intent = copy.lib(&format!("witness/{id}.intent"));
    age_intent(&copy, &id, 120);
    let mut backoff = nbm_admin::tick::RetryBackoff::default();
    nbm_admin::tick::retry_stale_intents(&ctx, &mut backoff).await;
    nbm_admin::tick::retry_stale_intents(&ctx, &mut backoff).await;
    assert!(intent.exists());
    let _held = ctx.config_lock.lock().await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        nbm_admin::tick::retry_stale_intents(&ctx, &mut backoff),
    )
    .await
    .expect("the backed-off realm is left alone");
}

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

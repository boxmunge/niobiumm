#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! restore.finalise seals only a store that still holds the member rows it checked and then
//! replayed: rows added to the put-back store while it runs end that finalise.
mod common;
use common::apply::*;
use common::crash::{disarm, SERIAL};
use common::restore::*;
use nbm_testkit::seed::member_sql;
use serde_json::json;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const U: &str = "01jf1000000000000000000009";

/// At fault point `point`, adds a realm admin with a passkey to the store at `store`.
fn add_member_at(point: &'static str, store: PathBuf) -> Arc<AtomicBool> {
    let fired = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&fired);
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name == point && !flag.swap(true, Ordering::SeqCst) {
            rusqlite::Connection::open(&store)
                .unwrap()
                .execute_batch(&member_sql(U, "Late", true, 1, 1))
                .unwrap();
        }
    })));
    fired
}

fn has_member(r: &Restored, id: &str) -> bool {
    let c = rusqlite::Connection::open(r.env.store_path(id)).unwrap();
    c.query_row(
        "SELECT COUNT(*) FROM users WHERE user_id = ?1",
        [U],
        |row| row.get::<_, i64>(0),
    )
    .unwrap()
        > 0
}

async fn state(r: &Restored) -> String {
    let s = r.admin.call("realm.status", json!({"realm": "shop"})).await;
    s["result"]["state"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn rows_added_after_the_checks_end_the_finalise_before_the_replay() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let fired = add_member_at("finalise.intent", r.env.store_path(&id));
    let f = finalise(&r.admin, json!({"realm": "shop"})).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    assert_eq!(f["error"]["code"], "snapshot_changed", "{f}");
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    assert_eq!(state(&r).await, "awaiting_finalise");
}

#[tokio::test]
async fn rows_added_after_the_replay_are_never_sealed() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let fired = add_member_at("finalise.replayed", r.env.store_path(&id));
    let f = finalise(&r.admin, json!({"realm": "shop"})).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    assert_eq!(f["ok"], false, "{f}");
    assert_ne!(state(&r).await, "ready");
    // The next call doesn't seal it either: the finalise is ended.
    let again = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(again["ok"], false, "{again}");
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    assert_ne!(state(&r).await, "ready");
    assert!(has_member(&r, &id));
}

/// Rows added between the last check and the seal's own store transaction end the finalise
/// with `snapshot_changed`, and its intent goes.
#[tokio::test]
async fn rows_added_just_before_the_seal_end_it_with_snapshot_changed() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let fired = add_member_at("finalise.sealing", r.env.store_path(&id));
    let f = finalise(&r.admin, json!({"realm": "shop"})).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    assert_eq!(f["error"]["code"], "snapshot_changed", "{f}");
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    assert_ne!(state(&r).await, "ready");
}

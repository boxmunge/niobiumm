#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A finalise interrupted after its store steps, on a store another connection keeps open:
//! its own `-wal` frames don't end the resume, other frames still do, and a store the steps
//! already changed is never placed again by a later finalise.
mod common;
use common::apply::*;
use common::crash::{arm, assert_same_normalised, disarm, restart, Restarted, SERIAL};
use common::restore::*;
use common::{rid, Env};
use nbm_testkit::seed::member_sql;
use serde_json::json;
use std::sync::atomic::Ordering;

const U: &str = "01jf1000000000000000000001";

/// `shop` with a member, snapshotted, the member disabled live (when `disable`); the
/// snapshot restored on a copy and finalised there with a crash copy taken at
/// `finalise.replayed`.
async fn crashed_after(disable: bool) -> (Live, Restored, String, Env) {
    let l = live().await;
    let id = shop(&l).await;
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    c.execute_batch(&member_sql(U, "Una", false, 1, 1)).unwrap();
    let snap = snapshot(&l, "shop").await;
    if disable {
        let a = json!({"realm": "shop", "user_id": U});
        ok("member.disable", &l.admin.call("member.disable", a).await);
    }
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let copy = Env::new();
    let fired = arm("finalise.replayed", &r.env, &copy);
    ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    (l, r, id, copy)
}

/// Leaves committed frames in the store's `-wal` and keeps the connection open, so they
/// stay there while admin starts.
fn hold_with_frames(env: &Env, id: &str, sql: &str) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.execute_batch(&format!("PRAGMA wal_autocheckpoint = 0; {sql}"))
        .unwrap();
    let wal = env.store_path(id).with_extension("sqlite-wal");
    assert!(std::fs::metadata(wal).unwrap().len() > 0);
    c
}

/// Restarts the copy, which leaves the finalise open, then resumes it with the next call.
async fn resumed(copy: Env, id: &str) -> (Restarted, serde_json::Value) {
    let rs = restart(copy).await;
    let want = vec![(
        id.to_owned(),
        "restore.finalise".into(),
        "unresolved".into(),
    )];
    assert_eq!(rs.admin.recovery, want);
    let v = finalise(&rs.admin, json!({"realm": "shop"})).await;
    (rs, v)
}

#[tokio::test]
async fn resume_takes_its_own_wal_frames_on_a_store_held_open() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, copy) = crashed_after(true).await;
    let held = hold_with_frames(
        &copy,
        &id,
        "INSERT INTO deny_jti VALUES ('jx', 1); DELETE FROM deny_jti WHERE jti = 'jx';",
    );
    let (rs, v) = resumed(copy, &id).await;
    ok("restore.finalise", &v);
    drop(held);
    assert_same_normalised(&r.env, &rs.env, &id);
}

#[tokio::test]
async fn resume_still_ends_on_frames_of_another_store() {
    let _g = SERIAL.lock().await;
    let (_l, _r, id, copy) = crashed_after(true).await;
    let held = hold_with_frames(
        &copy,
        &id,
        "UPDATE meta SET data_generation = randomblob(32);",
    );
    let (rs, v) = resumed(copy, &id).await;
    assert!(v["error"].is_object(), "{v}");
    assert!(!rs.env.lib(&format!("witness/{id}.intent")).exists());
    drop(held);
}

/// A store whose steps 6–7 committed under a finalise that was then ended can't be placed
/// at its snapshot's entry again, even when the replay changed no member: a cut is refused.
#[tokio::test]
async fn a_store_an_ended_finalise_replayed_is_not_placed_again() {
    let _g = SERIAL.lock().await;
    let (_l, _r, id, copy) = crashed_after(false).await;
    std::fs::remove_file(copy.lib(&format!("witness/{id}.intent"))).unwrap();
    let head = nbm_journal::read_head(&copy.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap();
    let rs = restart(copy).await;
    let args = json!({"realm": "shop", "replay_until_seq": head.seq});
    let refused = finalise(&rs.admin, args).await;
    assert_eq!(refused["error"]["code"], "conflict", "{refused}");
    assert_eq!(
        refused["error"]["field"], "/args/replay_until_seq",
        "{refused}"
    );
}

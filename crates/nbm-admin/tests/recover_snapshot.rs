#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Crash recovery of `export.snapshot`  : the `snapshot.taken` commit rolls
//! forward to the uninterrupted result, and a crash before it journals nothing.
mod common;
use common::apply::*;
use common::crash::{arm, assert_same, disarm, restart, Restarted, SERIAL};
use common::{rid, Env};
use nbm_types::fault::COMMIT_POINTS;
use serde_json::{json, Value};

/// Takes a snapshot on the live root with `point` armed; returns the live root's reply, the
/// id and the copy as it stood at the point (not yet restarted).
async fn crash_during(l: &Live, point: &'static str) -> (Value, String, Env) {
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy = Env::new();
    let fired = arm(point, &l.env, &copy);
    let reply = l
        .admin
        .call("export.snapshot", json!({"realm": "shop"}))
        .await;
    disarm();
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "{point} was not reached"
    );
    (ok("export.snapshot", &reply), id, copy)
}

fn last_line(env: &Env, id: &str) -> Value {
    let text = std::fs::read_to_string(env.journal_path(id)).unwrap();
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

async fn commit_case(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (_, id, copy) = crash_during(&l, point).await;
    let r: Restarted = restart(copy).await;
    assert_eq!(
        r.admin.recovery,
        vec![(
            id.clone(),
            "export.snapshot".to_owned(),
            "rolled_forward".to_owned()
        )]
    );
    assert_same(&l.env, &r.env, &id);
    let live_last = l.journal_lines(&id).last().unwrap().clone();
    assert_eq!(live_last["event"], "snapshot.taken");
    assert_eq!(
        last_line(&r.env, &id)["subject"]["generation_sha256"],
        live_last["subject"]["generation_sha256"]
    );
}

#[tokio::test]
async fn snapshot_recovers_from_commit_intent_written() {
    commit_case(COMMIT_POINTS[0]).await;
}

#[tokio::test]
async fn snapshot_recovers_from_commit_appended() {
    commit_case(COMMIT_POINTS[1]).await;
}

#[tokio::test]
async fn snapshot_recovers_from_commit_store_committed() {
    commit_case(COMMIT_POINTS[2]).await;
}

#[tokio::test]
async fn snapshot_recovers_from_commit_witness_written() {
    commit_case(COMMIT_POINTS[3]).await;
}

#[tokio::test]
async fn snapshot_crash_after_copy_journals_nothing() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (_, id, copy) = crash_during(&l, "export_snapshot.copied").await;
    assert!(
        std::fs::read_dir(copy.lib("export")).unwrap().count() > 0,
        "the copy was not on disk at the point"
    );
    let r = restart(copy).await;
    assert!(r.admin.recovery.is_empty(), "{:?}", r.admin.recovery);
    assert_ne!(last_line(&r.env, &id)["event"], "snapshot.taken");
    assert_consistent_names(&r.env);
}

fn assert_consistent_names(env: &Env) {
    for e in std::fs::read_dir(env.lib("export")).unwrap() {
        let n = e.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !n.ends_with(".sqlite") && !n.contains(".partial-"),
            "left behind: {n}"
        );
    }
}

#[tokio::test]
async fn snapshot_intent_op_is_export_snapshot() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (_, id, copy) = crash_during(&l, "commit.intent_written").await;
    let rec = nbm_journal::read_intent(&copy.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap();
    assert_eq!(rec.op, "export.snapshot");
}

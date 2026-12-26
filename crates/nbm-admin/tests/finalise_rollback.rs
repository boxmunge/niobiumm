#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! An interrupted `restore.finalise` and the store in place: the store it replaced put back
//! ends it so that store flushes again, staged changes seen on a resume must be accepted
//! before the finalise goes on, and a finalise still under way is never ended.
mod common;
use common::apply::*;
use common::crash::{arm, disarm, restart, Restarted, SERIAL};
use common::restore::*;
use common::{rid, Env};
use nbm_admin::flush::{flush_realm, Flush};
use nbm_testkit::seed::{member_sql, staged_sql};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

const U: &str = "01jf1000000000000000000001";

fn sql(env: &Env, id: &str, q: &str) {
    rusqlite::Connection::open(env.store_path(id))
        .unwrap()
        .execute_batch(q)
        .unwrap();
}

/// `shop` with a member, snapshotted and restored on a copy; also a raw copy of the live
/// store the snapshot replaced. Returns the live root, the restore, the id and that copy.
async fn setup(args: Value) -> (Live, Restored, String, PathBuf, Value) {
    let l = live().await;
    let id = shop(&l).await;
    sql(&l.env, &id, &member_sql(U, "Una", false, 1, 1));
    let snap = snapshot(&l, "shop").await;
    let replaced = raw_copy(&l, &id);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    (l, r, id, replaced, args)
}

/// Runs finalise on `r` with `point` armed; returns the copy taken there.
async fn crash_at(r: &Restored, point: &'static str, args: &Value) -> Env {
    let copy = Env::new();
    let fired = arm(point, &r.env, &copy);
    ok("restore.finalise", &finalise(&r.admin, args.clone()).await);
    disarm();
    assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
    copy
}

/// Puts `store` in place of `id`'s store on `env`, its `-wal` and `-shm` removed.
fn put_back(env: &Env, id: &str, store: &PathBuf) {
    let dst = env.store_path(id);
    for ext in ["sqlite-wal", "sqlite-shm"] {
        std::fs::remove_file(dst.with_extension(ext)).ok();
    }
    std::fs::copy(store, &dst).unwrap();
}

fn intent_open(env: &Env, id: &str) -> bool {
    env.lib(&format!("witness/{id}.intent")).exists()
}

fn journaled(env: &Env, id: &str, event: &str) -> usize {
    let text = std::fs::read_to_string(env.journal_path(id)).unwrap();
    text.lines()
        .filter(|l| serde_json::from_str::<Value>(l).unwrap()["event"] == event)
        .count()
}

/// `front` disables U on the store in place and leaves its marker.
fn front_disables(env: &Env, id: &str) {
    let staged = staged_sql("user.disabled", &json!({"user_id": U}), common::NOW);
    let q = format!("UPDATE users SET state = 'disabled' WHERE user_id = '{U}';{staged}");
    sql(env, id, &q);
    let marker = env.lib("data/outbox-pending");
    std::fs::create_dir_all(&marker).unwrap();
    std::fs::write(marker.join(id), b"").unwrap();
}

async fn state(rs: &Restarted) -> Value {
    let s = rs
        .admin
        .call("realm.status", json!({"realm": "shop"}))
        .await;
    ok("realm.status", &s)["state"].clone()
}

#[tokio::test]
async fn start_up_ends_a_finalise_left_open_over_the_store_it_replaced() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, replaced, args) = setup(json!({"realm": "shop"})).await;
    let copy = crash_at(&r, "finalise.migrated", &args).await;
    put_back(&copy, &id, &replaced);
    let rs = restart(copy).await;
    let want = vec![(id.clone(), "restore.finalise".into(), "discarded".into())];
    assert_eq!(rs.admin.recovery, want);
    assert!(!intent_open(&rs.env, &id));
    assert_eq!(state(&rs).await, "ready");
    // Changes made there reach the journal again.
    front_disables(&rs.env, &id);
    let before = journaled(&rs.env, &id, "user.disabled");
    let f = flush_realm(&rs.admin.ctx, rid(&id)).await.unwrap();
    assert_eq!(f, Flush::Done);
    assert_eq!(journaled(&rs.env, &id, "user.disabled"), before + 1);
    assert!(!rs.env.lib(&format!("witness/{id}.unflushed")).exists());
}

#[tokio::test]
async fn a_flush_ends_a_parked_finalise_once_the_store_it_replaced_is_back() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, replaced, args) = setup(json!({"realm": "shop"})).await;
    let copy = crash_at(&r, "finalise.replayed", &args).await;
    let rs = restart(copy).await;
    assert_eq!(rs.admin.recovery[0].2, "unresolved");
    put_back(&rs.env, &id, &replaced);
    let f = flush_realm(&rs.admin.ctx, rid(&id)).await.unwrap();
    assert_eq!(f, Flush::Done);
    assert!(!intent_open(&rs.env, &id));
    // No longer parked: mutating ops run again.
    let a = json!({"realm": "shop", "user_id": U});
    ok("member.disable", &rs.admin.call("member.disable", a).await);
}

#[tokio::test]
async fn a_resumed_finalise_asks_to_accept_staged_changes_and_goes_on_once_accepted() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _, args) = setup(json!({"realm": "shop"})).await;
    let copy = crash_at(&r, "finalise.migrated", &args).await;
    let record = copy.lib(&format!("witness/{id}.unflushed"));
    std::fs::write(&record, b"").unwrap();
    let rs = restart(copy).await;
    assert_eq!(rs.admin.recovery[0].2, "unresolved");
    let first = finalise(&rs.admin, args.clone()).await;
    let gap = (
        "conflict".to_owned(),
        Some("/args/accept_journal_gap".to_owned()),
    );
    assert_eq!(refused(&first), gap, "{first}");
    assert!(
        intent_open(&rs.env, &id),
        "the refusal must keep the finalise"
    );
    // Any other change to the arguments is still refused.
    let other = json!({"realm": "shop", "accept_journal_gap": true, "replay_until_seq": 1});
    let v = finalise(&rs.admin, other).await;
    assert_eq!(
        refused(&v),
        ("conflict".into(), Some("/args".into())),
        "{v}"
    );
    let accepted = json!({"realm": "shop", "accept_journal_gap": true});
    let res = ok("restore.finalise", &finalise(&rs.admin, accepted).await);
    assert_eq!(res["journal"], "gap", "{res}");
    assert!(!record.exists());
    assert_eq!(state(&rs).await, "ready");
    common::crash::assert_consistent(&rs.env, &id);
}

#[tokio::test]
async fn staged_changes_seen_on_a_resume_already_accepted_are_reported_as_a_gap() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _, args) = setup(json!({"realm": "shop", "accept_journal_gap": true})).await;
    let copy = crash_at(&r, "finalise.replayed", &args).await;
    std::fs::write(copy.lib(&format!("witness/{id}.unflushed")), b"").unwrap();
    let rs = restart(copy).await;
    let res = ok("restore.finalise", &finalise(&rs.admin, args).await);
    assert_eq!(res["journal"], "gap", "{res}");
}

#[tokio::test]
async fn a_finalise_under_way_is_never_ended_by_start_up_or_a_flush() {
    let _g = SERIAL.lock().await;
    for point in [
        "finalise.intent",
        "finalise.migrated",
        "finalise.replayed",
        "finalise.anchored",
        "finalise.gen_written",
    ] {
        let (_l, r, id, _, args) = setup(json!({"realm": "shop"})).await;
        let copy = crash_at(&r, point, &args).await;
        let rs = restart(copy).await;
        assert_eq!(rs.admin.recovery[0].2, "unresolved", "{point}");
        let f = flush_realm(&rs.admin.ctx, rid(&id)).await.unwrap();
        assert_eq!(f, Flush::IntentOpen, "{point}");
        assert!(intent_open(&rs.env, &id), "{point}");
        let res = ok("restore.finalise", &finalise(&rs.admin, args).await);
        assert_eq!(res["journal"], "complete", "{point}: {res}");
    }
}

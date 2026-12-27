#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Resuming an interrupted `restore.finalise`: start-up leaves it open (the realm awaiting
//! finalise) and the next call with the same arguments finishes it, and a store put back
//! under the open intent is never sealed.
mod common;
use common::apply::*;
use common::crash::{arm, assert_same_normalised, disarm, restart, Restarted, SERIAL};
use common::restore::*;
use common::{outcome_name, rid, Env};
use nbm_admin::ctx::{RealmTable, SignerHandle};
use nbm_admin::locks::RealmLocks;
use nbm_admin::paths::Paths;
use nbm_admin::{dispatch, recover_all, Ctx};
use nbm_journal::{read_intent, write_intent};
use nbm_proto::{SignerClient, SignerRequest};
use nbm_testkit::seed::member_sql;
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_testkit::{assert_schema, SchemaKind};
use nbm_types::fault::COMMIT_POINTS;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const U: &str = "01jf1000000000000000000001";

/// `shop` with a member, snapshotted, then the member disabled on the live root; the
/// snapshot restored on a copy. Returns the live root, the restore, the id and the snapshot.
async fn setup() -> (Live, Restored, String, PathBuf) {
    let l = live().await;
    let id = shop(&l).await;
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    c.execute_batch(&member_sql(U, "Una", false, 1, 1)).unwrap();
    let snap = snapshot(&l, "shop").await;
    let a = json!({"realm": "shop", "user_id": U});
    ok("member.disable", &l.admin.call("member.disable", a).await);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    (l, r, id, snap)
}

/// Runs finalise on `r` to the end with `point` armed; returns the copy taken there.
async fn crash_at(r: &Restored, point: &'static str) -> Env {
    crash_with(r, point, json!({"realm": "shop"})).await
}

async fn crash_with(r: &Restored, point: &'static str, args: Value) -> Env {
    let copy = Env::new();
    let fired = arm(point, &r.env, &copy);
    ok("restore.finalise", &finalise(&r.admin, args).await);
    disarm();
    assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
    copy
}

/// Restarts the crashed copy: start-up leaves the finalise open, the realm reads awaiting
/// finalise, and the next call with `args` resumes it. Returns the copy and that answer.
async fn resumed_with(copy: Env, id: &str, args: Value) -> (Restarted, Value) {
    let rs = restart(copy).await;
    let want = vec![(
        id.to_owned(),
        "restore.finalise".into(),
        "unresolved".into(),
    )];
    assert_eq!(rs.admin.recovery, want);
    let s = rs
        .admin
        .call("realm.status", json!({"realm": "shop"}))
        .await;
    assert_eq!(s["result"]["state"], "awaiting_finalise", "{s}");
    let v = finalise(&rs.admin, args).await;
    (rs, v)
}

async fn resumed(copy: Env, id: &str) -> Restarted {
    let (rs, v) = resumed_with(copy, id, json!({"realm": "shop"})).await;
    ok("restore.finalise", &v);
    rs
}

/// [`resumed_with`] for a resume that ends the finalise: refused, its intent gone.
async fn ended(copy: Env, id: &str, args: Value) -> (Restarted, Value) {
    let (rs, v) = resumed_with(copy, id, args).await;
    assert!(v["error"].is_object(), "{v}");
    assert!(!rs.env.lib(&format!("witness/{id}.intent")).exists());
    (rs, v)
}

/// The `restore.finalised` audit record: `(actor_kind, details)`.
fn audit(env: &Env, id: &str) -> (String, Value) {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    let sql = "SELECT actor_kind, details FROM audit WHERE event = 'restore.finalised'";
    let (k, d): (String, String) = c
        .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    (k, serde_json::from_str(&d).unwrap())
}

fn events(env: &Env, id: &str, event: &str) -> usize {
    let text = std::fs::read_to_string(env.journal_path(id)).unwrap();
    text.lines()
        .filter(|l| serde_json::from_str::<Value>(l).unwrap()["event"] == event)
        .count()
}

async fn signer_kids(env: &Env, id: &str) -> Vec<String> {
    let sock = env.root.join("run/niobiumm/signer/signer.sock");
    let mut s = SignerClient::connect(&sock, env.uid).await.unwrap();
    let r = s
        .call(SignerRequest::KeyList { realm_id: rid(id) })
        .await
        .unwrap();
    let mut kids: Vec<String> = r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    kids.sort();
    kids
}

#[tokio::test]
async fn resume_after_replayed_keeps_counts() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.replayed").await;
    let rs = resumed(copy, &id).await;
    assert_same_normalised(&r.env, &rs.env, &id);
    let (live_actor, live) = audit(&r.env, &id);
    let (actor, got) = audit(&rs.env, &id);
    assert_eq!(got, live);
    assert_eq!(got["users_disabled_by_replay"], 1, "{got}");
    // A call finished it, so the actor is the socket's.
    assert_eq!(
        (live_actor.as_str(), actor.as_str()),
        ("admin_socket", "admin_socket")
    );
}

/// Either side of `replayed`, the counts are the uninterrupted run's. An intent still at
/// `migrated` over a store whose steps 6–7 committed takes them from the intent; one at
/// `replayed` over a store that never committed them runs them again.
#[tokio::test]
async fn resume_across_replayed_window_never_recounts() {
    let _g = SERIAL.lock().await;
    for put_back in [false, true] {
        let (_l, r, id, snap) = setup().await;
        let copy = crash_at(&r, "finalise.replayed").await;
        let w = copy.lib("witness");
        if put_back {
            std::fs::copy(&snap, copy.store_path(&id)).unwrap();
            let _ = std::fs::remove_file(copy.store_path(&id).with_extension("sqlite-wal"));
        } else {
            let mut rec = read_intent(&w, &rid(&id)).unwrap().unwrap();
            assert_eq!(rec.step, "replayed");
            rec.step = "migrated".into();
            write_intent(&w, &rid(&id), &rec).unwrap();
        }
        let rs = resumed(copy, &id).await;
        let (live, got) = (audit(&r.env, &id).1, audit(&rs.env, &id).1);
        assert_eq!(got, live, "put back: {put_back}");
        assert_eq!(got["users_disabled_by_replay"], 1, "{got}");
    }
}

#[tokio::test]
async fn resume_after_keys_made_uses_recorded_kids() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.keys_made").await;
    let mut kids = read_intent(&copy.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap()
        .kids;
    kids.sort();
    assert_eq!(kids.len(), 2);
    let rs = resumed(copy, &id).await;
    let cfg: Value =
        serde_json::from_slice(&std::fs::read(rs.env.lib(&format!("config/{id}.json"))).unwrap())
            .unwrap();
    let mut in_config: Vec<String> = cfg["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    in_config.sort();
    assert_eq!(in_config, kids);
    assert_eq!(signer_kids(&rs.env, &id).await, kids);
    assert_same_normalised(&r.env, &rs.env, &id);
}

#[tokio::test]
async fn resume_mid_seal_commit_never_doubles_lines() {
    let _g = SERIAL.lock().await;
    for point in COMMIT_POINTS {
        let (_l, r, id, _) = setup().await;
        let copy = crash_at(&r, point).await;
        let rs = resumed(copy, &id).await;
        assert_eq!(events(&rs.env, &id, "restore.finalised"), 1, "{point}");
        assert_eq!(events(&rs.env, &id, "realm.applied"), 2, "{point}");
        assert_same_normalised(&r.env, &rs.env, &id);
    }
}

#[tokio::test]
async fn resume_after_sealed_writes_generation() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.sealed").await;
    let rs = resumed(copy, &id).await;
    let s = ok(
        "realm.status",
        &rs.admin
            .call("realm.status", json!({"realm": "shop"}))
            .await,
    );
    assert_eq!(s["state"], "ready", "{s}");
    // `assert_same` checks `.gen` against the store's generation.
    assert_same_normalised(&r.env, &rs.env, &id);
}

/// A store put back, with a real crash: past `replayed`, the snapshot is put back; the
/// resuming call refuses to seal it and removes the intent; a fresh finalise then starts
/// from the checks.
#[tokio::test]
async fn store_put_back_under_open_intent_is_ended_by_the_next_call() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, snap) = setup().await;
    let copy = crash_at(&r, "finalise.keys_set").await;
    std::fs::copy(&snap, copy.store_path(&id)).unwrap();
    let _ = std::fs::remove_file(copy.store_path(&id).with_extension("sqlite-wal"));
    let (rs, _) = ended(copy, &id, json!({"realm": "shop"})).await;
    let res = ok(
        "restore.finalise",
        &finalise(&rs.admin, json!({"realm": "shop"})).await,
    );
    assert_eq!(res["users_disabled_by_replay"], 1, "{res}");
    assert_eq!(
        res["keys_retired"], 2,
        "the abandoned run's two keys: {res}"
    );
    common::crash::assert_consistent(&rs.env, &id);
}

/// A store put back before any append: crashed with the seal's lines only in the intent, the snapshot put
/// back; the resuming call ends the finalise without writing a seal line.
#[tokio::test]
async fn seal_intent_over_put_back_store_appends_nothing() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, snap) = setup().await;
    let copy = crash_at(&r, COMMIT_POINTS[0]).await;
    std::fs::copy(&snap, copy.store_path(&id)).unwrap();
    let _ = std::fs::remove_file(copy.store_path(&id).with_extension("sqlite-wal"));
    let (rs, _) = ended(copy, &id, json!({"realm": "shop"})).await;
    assert_eq!(events(&rs.env, &id, "restore.finalised"), 0);
    assert_eq!(events(&rs.env, &id, "realm.applied"), 1);
}

/// A journal rewritten under an open intent (a valid chain that drops the
/// revocation) is never replayed and re-witnessed: the resuming call ends the finalise.
#[tokio::test]
async fn journal_rewritten_under_open_intent_is_refused() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.migrated").await;
    let text = std::fs::read_to_string(copy.journal_path(&id)).unwrap();
    let kept: String = text
        .lines()
        .take_while(|l| serde_json::from_str::<Value>(l).unwrap()["event"] != "user.disabled")
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(kept.len() < text.len(), "no revocation to drop");
    std::fs::write(copy.journal_path(&id), kept).unwrap();
    let (rs, _) = ended(copy, &id, json!({"realm": "shop"})).await;
    let s = rs
        .admin
        .call("realm.status", json!({"realm": "shop"}))
        .await;
    assert_eq!(s["result"]["state"], "awaiting_finalise", "{s}");
}

/// Crashed at `migrated`, the same older-schema snapshot put back; the
/// resume migrates it again and ends ready.
#[tokio::test]
async fn put_back_v1_snapshot_after_migrated_is_migrated_again() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    nbm_testkit::seed::downgrade_to_v1(&snap);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let copy = crash_at(&r, "finalise.migrated").await;
    std::fs::copy(&snap, copy.store_path(&id)).unwrap();
    let _ = std::fs::remove_file(copy.store_path(&id).with_extension("sqlite-wal"));
    let rs = resumed(copy, &id).await;
    let s = rs
        .admin
        .call("realm.status", json!({"realm": "shop"}))
        .await;
    assert_eq!(s["result"]["state"], "ready", "{s}");
    common::crash::assert_consistent(&rs.env, &id);
}

/// A context on `env` without the socket, so the test decides when the signer runs.
async fn ctx_for(env: &Env) -> Ctx {
    let paths = Paths::new(env.root.clone());
    Ctx {
        config_lock: tokio::sync::Mutex::new(()),
        signer: SignerHandle::connect(paths.clone(), env.uid, Duration::from_secs(5))
            .await
            .unwrap(),
        realms: RealmTable::load(&paths).unwrap(),
        paths,
        clock: Arc::new(nbm_types::SystemClock),
        locks: RealmLocks::default(),
        pool: nbm_store::Pool::new(),
        starting: Default::default(),
        parked: Default::default(),
        finalising: Default::default(),
        exports: Default::default(),
    }
}

async fn call(ctx: &Ctx, op: &str, args: Value) -> Value {
    let line = common::req(op, args).to_string();
    let req = nbm_admin::envelope::parse_request(line.as_bytes()).unwrap();
    dispatch(ctx, req).await
}

/// Crashed at `keys_listed`, then start-up recovery, which leaves the finalise open.
async fn unresolved_at_keys_listed() -> (Live, Restored, String, Env, Ctx) {
    let (l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.keys_listed").await;
    let (_signer, rt) = copy.start_killable_signer().await;
    let ctx = ctx_for(&copy).await;
    rt.shutdown_background();
    let report = recover_all(&ctx).await.unwrap();
    let got: Vec<_> = report
        .recovered
        .iter()
        .map(|(i, op, o)| (i.to_string(), op.clone(), outcome_name(o)))
        .collect();
    assert_eq!(
        got,
        vec![(id.clone(), "restore.finalise".into(), "unresolved")]
    );
    assert!(copy.lib(&format!("witness/{id}.intent")).exists());
    (l, r, id, copy, ctx)
}

#[tokio::test]
async fn next_call_resumes_when_startup_could_not() {
    let _g = SERIAL.lock().await;
    let (_l, _r, id, copy, ctx) = unresolved_at_keys_listed().await;
    let h = call(&ctx, "health", json!({})).await;
    let warnings = h["result"]["realms"][0]["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| w["code"] == "intent_open"), "{h}");
    let a = json!({"realm": "shop", "user_id": U});
    let r = call(&ctx, "member.enable", a).await;
    assert_eq!(refused(&r).0, "conflict", "{r}");
    // Steps 6–7 set the store's epoch, but the realm isn't finalised yet.
    let s = call(&ctx, "realm.status", json!({"realm": "shop"})).await;
    assert_eq!(s["result"]["state"], "awaiting_finalise", "{s}");
    assert!(s["result"]["finalised_at"].is_null(), "{s}");
    let _signer = copy.start_signer().await;
    let res = ok(
        "restore.finalise",
        &call(&ctx, "restore.finalise", json!({"realm": "shop"})).await,
    );
    assert_schema("restore.finalise", SchemaKind::Result, &res);
    assert_eq!(res["users_disabled_by_replay"], 1, "{res}");
    let s = ok(
        "realm.status",
        &call(&ctx, "realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "ready", "{s}");
    common::crash::assert_consistent(&copy, &id);
}

#[tokio::test]
async fn call_with_other_args_conflicts() {
    let _g = SERIAL.lock().await;
    let (_l, _r, id, copy, ctx) = unresolved_at_keys_listed().await;
    let other = json!({"realm": "shop", "replay_until_seq": 1});
    let r = call(&ctx, "restore.finalise", other).await;
    assert_eq!(
        refused(&r),
        ("conflict".into(), Some("/args".into())),
        "{r}"
    );
    let m = r["error"]["message"].as_str().unwrap();
    assert!(
        m.starts_with("An interrupted finalise of shop with other arguments is still open: {")
            && m.contains(r#""accept_journal_gap":false"#),
        "{m}"
    );
    assert!(copy.lib(&format!("witness/{id}.intent")).exists());
}

/// A sealing commit that resumes beside a `-wal` whose frames carry another generation
/// leaves both files exactly as they were and keeps the finalise open for a retry: the
/// frames are neither folded into the put-back store nor taken for its own.
#[tokio::test]
async fn a_seal_resume_beside_a_foreign_wal_is_retried_and_leaves_both_files_untouched() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, COMMIT_POINTS[0]).await;
    let store = copy.store_path(&id);
    let wal = store.with_extension("sqlite-wal");
    nbm_testkit::raw_store(&store)
        .unwrap()
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0; UPDATE meta SET data_generation = randomblob(32);",
        )
        .unwrap();
    let before = (std::fs::read(&store).unwrap(), std::fs::read(&wal).unwrap());
    assert!(!before.1.is_empty());
    let (rs, v) = resumed_with(copy, &id, json!({"realm": "shop"})).await;
    assert!(v["error"].is_object(), "{v}");
    assert!(rs.env.lib(&format!("witness/{id}.intent")).exists(), "{v}");
    let after = (std::fs::read(&store).unwrap(), std::fs::read(&wal).unwrap());
    assert!(after == before, "the store or its -wal changed: {v}");
}

/// New arguments after the snapshot was put back again under an open finalise: the old
/// finalise ends and the call runs with the new arguments.
#[tokio::test]
async fn new_arguments_after_a_snapshot_put_back_again_start_a_fresh_finalise() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, snap) = setup().await;
    let copy = crash_at(&r, "finalise.keys_listed").await;
    std::fs::copy(&snap, copy.store_path(&id)).unwrap();
    let _ = std::fs::remove_file(copy.store_path(&id).with_extension("sqlite-wal"));
    let rs = restart(copy).await;
    let other = json!({"realm": "shop", "accept_journal_gap": true});
    ok("restore.finalise", &finalise(&rs.admin, other).await);
    assert!(!rs.env.lib(&format!("witness/{id}.intent")).exists());
    common::crash::assert_consistent(&rs.env, &id);
}

/// A failed migration on the resume path: crashed at `intent` over an older-schema snapshot,
/// the resuming call's migration fails. The finalise ends, its intent gone, the store as it was.
#[tokio::test]
async fn resumed_migration_failure_ends_discarded_with_the_store_unchanged() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    nbm_testkit::seed::downgrade_to_v1(&snap);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let copy = crash_at(&r, "finalise.intent").await;
    let store = copy.store_path(&id);
    let before = StoreSnapshot::take(&store);
    std::env::set_var("NBM_TEST_FAIL_MIGRATION", "1");
    let (rs, v) = ended(copy, &id, json!({"realm": "shop"})).await;
    std::env::remove_var("NBM_TEST_FAIL_MIGRATION");
    assert_eq!(v["error"]["code"], "realm_not_ready", "{v}");
    assert_eq!(StoreSnapshot::take(&store), before);
    let version: i64 = rusqlite::Connection::open(&store)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 1);
    let s = ok(
        "realm.status",
        &rs.admin
            .call("realm.status", json!({"realm": "shop"}))
            .await,
    );
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
}

/// Other arguments over a finalise cut short before steps 6–7 reached the main file, its
/// store not put back: the open finalise is kept (conflict) with its recorded step.
#[tokio::test]
async fn other_arguments_keep_a_finalise_cut_short_before_its_reset() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.migrated").await;
    let rs = restart(copy).await;
    let other = json!({"realm": "shop", "replay_until_seq": 1});
    let v = finalise(&rs.admin, other).await;
    assert_eq!(
        refused(&v),
        ("conflict".into(), Some("/args".into())),
        "{v}"
    );
    let rec = read_intent(&rs.env.lib("witness"), &rid(&id));
    assert_eq!(rec.unwrap().unwrap().step, "migrated");
}

/// A stop while the migration step runs: the answer is the stop's, not a failed
/// migration, and the intent stays at its last finished step for the next call.
#[tokio::test]
async fn a_stop_during_migration_keeps_the_intent() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    nbm_testkit::seed::downgrade_to_v1(&snap);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let ctx = Arc::clone(&r.admin.ctx);
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name == "migration.failing" {
            ctx.exports.stop();
        }
    })));
    std::env::set_var("NBM_TEST_FAIL_MIGRATION", "1");
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    std::env::remove_var("NBM_TEST_FAIL_MIGRATION");
    disarm();
    let m = v["error"]["message"].as_str().unwrap();
    assert!(m.contains("stopping"), "{v}");
    let rec = read_intent(&r.env.lib("witness"), &rid(&id));
    assert_eq!(rec.unwrap().unwrap().step, "checked");
}

/// A rebuilt box's finalise crashes after its seal's journal
/// appends, then the backup is put back. The resuming call refuses the seal, so the abandoned
/// skeleton `realm.applied` stays in the journal. It is marked, so the next
/// finalise rebuilds the skeleton again and reports `requires_apply`.
#[tokio::test]
async fn abandoned_skeleton_seal_is_what_the_next_finalise_reads() {
    let _g = SERIAL.lock().await;
    let (l, r, id) = gap_case(Gap::RebuiltBox).await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    let copy = crash_with(&r, "commit.appended", args.clone()).await;
    assert_eq!(events(&copy, &id, "realm.applied"), 1, "the skeleton");
    let snap = std::fs::read_dir(l.env.lib("export"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .next()
        .unwrap();
    std::fs::copy(&snap, copy.store_path(&id)).unwrap();
    let _ = std::fs::remove_file(copy.store_path(&id).with_extension("sqlite-wal"));
    let (rs, _) = ended(copy, &id, args.clone()).await;
    assert_eq!(events(&rs.env, &id, "realm.applied"), 1, "abandoned, kept");
    let res = ok("restore.finalise", &finalise(&rs.admin, args).await);
    // The abandoned skeleton is marked, so it reads as no configuration: `requires_apply`
    // again, with the skeleton's revision counted and no clients.
    assert_eq!(
        (&res["journal"], &res["configuration"], &res["revision"]),
        (&json!("gap"), &json!("requires_apply"), &json!(2)),
        "{res}"
    );
    assert_eq!(res["secrets_invalidated"], 0, "{res}");
    common::crash::assert_consistent(&rs.env, &id);
}

/// Start-up leaves an open finalise for its next call: admin serves at once, health says the
/// finalise waits for its call, the realm reads awaiting finalise, and the call finishes it.
#[tokio::test]
async fn start_up_leaves_an_open_finalise_for_its_next_call() {
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let copy = crash_at(&r, "finalise.migrated").await;
    let rs = restart(copy).await;
    let rec = read_intent(&rs.env.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap();
    assert_eq!(rec.step, "migrated", "start-up did not resume it");
    let h = ok("health", &rs.admin.call("health", json!({})).await);
    let open = h["realms"][0]["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == "intent_open")
        .cloned()
        .unwrap_or_else(|| panic!("{h}"));
    assert!(
        open["message"].as_str().unwrap().contains("called again"),
        "{open}"
    );
    let s = ok(
        "realm.status",
        &rs.admin
            .call("realm.status", json!({"realm": "shop"}))
            .await,
    );
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    ok(
        "restore.finalise",
        &finalise(&rs.admin, json!({"realm": "shop"})).await,
    );
    let s = ok(
        "realm.status",
        &rs.admin
            .call("realm.status", json!({"realm": "shop"}))
            .await,
    );
    assert_eq!(s["state"], "ready", "{s}");
    assert_same_normalised(&r.env, &rs.env, &id);
}

/// A stop while a finalise runs: admin ends at once and cleanly (no false missed flush),
/// charges nothing, and the finalise stops between steps with its intent kept; the realm
/// reads awaiting finalise until the next call finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_a_finalise_ends_admin_cleanly_and_keeps_its_intent() {
    use common::run_dir::{ends_file, note, wait_started};
    let _g = SERIAL.lock().await;
    let (_l, r, id, _) = setup().await;
    let env = Env::new();
    common::crash::copy_root(&r.env, &env);
    let _signer = env.start_signer().await;
    let server = nbm_admin::Server::bind(nbm_admin::AdminConfig::new(env.root.clone(), env.uid))
        .await
        .unwrap();
    let admin = common::Admin {
        sock: env.root.join("run/niobiumm/admin/admin.sock"),
        ctx: server.ctx(),
        recovery: Vec::new(),
    };
    wait_started(&admin.ctx).await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve_until(async {
        let _ = stopped.await;
    }));
    let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&reached);
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name == "finalise.migrated" && !flag.swap(true, Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1500));
        }
    })));
    let mut conn = admin.connect().await;
    conn.send(&common::req("restore.finalise", json!({"realm": "shop"})))
        .await;
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while !reached.load(Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < until,
            "the finalise never migrated"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.send(()).unwrap();
    let served = tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("admin ended within its stop time")
        .unwrap();
    served.unwrap();
    let v = conn.recv().await;
    disarm();
    assert!(
        v["error"]["message"].as_str().unwrap().contains("stopping"),
        "{v}"
    );
    let rec = read_intent(&env.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap();
    assert_eq!(rec.step, "migrated");
    assert!(
        !note(&env).exists() && !ends_file(&env).exists(),
        "a stop charges nothing"
    );
    let copy = Env::new();
    common::crash::copy_root(&env, &copy);
    let rs = resumed(copy, &id).await;
    let s = ok(
        "realm.status",
        &rs.admin
            .call("realm.status", json!({"realm": "shop"}))
            .await,
    );
    assert_eq!(s["state"], "ready", "{s}");
    common::crash::assert_consistent(&rs.env, &id);
}

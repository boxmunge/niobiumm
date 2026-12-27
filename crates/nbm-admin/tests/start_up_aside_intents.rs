#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A realm set aside at start-up with an unfinished operation: nothing retries it while it
//! is set aside, `realm.tombstone` still retires it, `restore.finalise` keeps the record
//! unless a snapshot was put back, and `realm.retry_start_up` finishes it.
mod common;
use common::apply::*;
use common::crash::{arm, disarm, restart, SERIAL};
use common::restore::*;
use common::Env;
use nbm_testkit::seed::member_sql;
use serde_json::json;
use std::sync::atomic::Ordering;

const U: &str = "01jf1000000000000000000001";

/// Notes that the last two starts of `env`'s admin ended during `id`'s recovery.
fn ended_twice_in_recovery(env: &Env, id: &str) {
    let dir = env.root.join("run/niobiumm/admin");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("starting"), format!("doing recovery {id} 1\n")).unwrap();
}

/// Waits until the start-up work of a start that serves first is done.
async fn started(env: &Env) {
    let note = env.root.join("run/niobiumm/admin/starting");
    let deadline = std::time::Instant::now()
        .checked_add(std::time::Duration::from_secs(20))
        .unwrap();
    while note.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "start-up work never ended"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn intent_open(env: &Env, id: &str) -> bool {
    env.lib(&format!("witness/{id}.intent")).exists()
}

#[tokio::test]
async fn tombstone_retires_a_realm_set_aside_with_an_unfinished_operation() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    rusqlite::Connection::open(l.env.store_path(&id))
        .unwrap()
        .execute_batch(&member_sql(U, "Una", false, 1, 1))
        .unwrap();
    let crashed = Env::new();
    let fired = arm("commit.intent_written", &l.env, &crashed);
    let a = json!({"realm": "shop", "user_id": U});
    let _ = l.admin.call("member.disable", a).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let r = restart(crashed).await;
    started(&r.env).await;
    assert!(intent_open(&r.env, &id));
    let t = r
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    ok("realm.tombstone", &t);
    assert!(!intent_open(&r.env, &id));
    assert!(!r.env.root.join("run/niobiumm/admin/set-aside").exists());
}

#[tokio::test]
async fn finalise_on_a_realm_set_aside_keeps_a_sealed_finalise_for_retry_start_up() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let crashed = Env::new();
    let fired = arm("finalise.gen_written", &r.env, &crashed);
    ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let _signer = crashed.start_signer().await;
    let (admin, rt) = crashed.start_killable_admin().await;
    started(&crashed).await;
    assert!(intent_open(&crashed, &id));

    let f = finalise(&admin, json!({"realm": "shop"})).await;
    assert_eq!(f["error"]["code"], "conflict", "{f}");
    let fix = f["error"]["fix"].as_str().unwrap();
    assert!(fix.contains("realm.retry_start_up"), "{f}");
    assert!(intent_open(&crashed, &id), "the record is kept");

    let retried = ok(
        "realm.retry_start_up",
        &admin.call("realm.retry_start_up", json!({})).await,
    );
    assert_eq!(retried["retried"], json!([id]));
    // The next start leaves the finalise open; the next call finishes it.
    assert!(fix.contains("run restore.finalise again"), "{f}");
    assert!(intent_open(&crashed, &id));
    drop(admin);
    tokio::task::spawn_blocking(move || rt.shutdown_timeout(std::time::Duration::from_secs(10)))
        .await
        .unwrap();
    let admin = crashed
        .start_admin(std::time::Duration::from_secs(30))
        .await;
    started(&crashed).await;
    assert!(intent_open(&crashed, &id));
    ok(
        "restore.finalise",
        &finalise(&admin, json!({"realm": "shop"})).await,
    );
    assert!(!intent_open(&crashed, &id));
    let s = ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "ready", "{s}");
}

/// A realm set aside with an unfinished member.disable, in a restarted admin.
async fn aside_with_an_unfinished_disable() -> (common::crash::Restarted, String) {
    let l = live().await;
    let id = shop(&l).await;
    rusqlite::Connection::open(l.env.store_path(&id))
        .unwrap()
        .execute_batch(&member_sql(U, "Una", false, 1, 1))
        .unwrap();
    let crashed = Env::new();
    let fired = arm("commit.intent_written", &l.env, &crashed);
    let a = json!({"realm": "shop", "user_id": U});
    let _ = l.admin.call("member.disable", a).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let r = restart(crashed).await;
    started(&r.env).await;
    assert!(intent_open(&r.env, &id));
    (r, id)
}

fn intent_op(env: &Env, id: &str) -> Option<String> {
    let text = std::fs::read_to_string(env.lib(&format!("witness/{id}.intent"))).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v["op"].as_str().map(str::to_owned)
}

fn disabled(env: &Env, id: &str) -> bool {
    rusqlite::Connection::open(env.store_path(id))
        .unwrap()
        .query_row(
            "SELECT state = 'disabled' FROM users WHERE user_id = ?1",
            [U],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
}

/// A tombstone of a set-aside realm that is cut short before its commit point is undone by
/// recovery, and the unfinished operation's record comes back with the realm.
#[tokio::test]
async fn a_tombstone_cut_short_before_its_commit_gives_the_record_back() {
    let _g = SERIAL.lock().await;
    let (r, id) = aside_with_an_unfinished_disable().await;
    let crashed = Env::new();
    let fired = arm("tombstone.intent", &r.env, &crashed);
    let _ = r
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    let rs = restart(crashed).await;
    started(&rs.env).await;
    assert!(!rs
        .env
        .lib(&format!("witness/{id}.intent.retiring"))
        .exists());
    assert!(
        intent_op(&rs.env, &id).as_deref() == Some("member.disable") || disabled(&rs.env, &id),
        "the unfinished member.disable was lost"
    );
}

/// A tombstone of a set-aside realm cut short before its commit, with the run directory kept
/// (the host's tmpfs survives admin's restarts): the next start keeps the realm set aside (no
/// witness generation was written) with the unfinished operation's record still aside, and
/// running realm.tombstone again finishes it.
#[tokio::test]
async fn a_tombstone_cut_short_on_a_realm_still_set_aside_runs_again() {
    let _g = SERIAL.lock().await;
    let (r, id) = aside_with_an_unfinished_disable().await;
    let crashed = Env::new();
    let run = "run/niobiumm/admin/set-aside";
    std::fs::create_dir_all(crashed.root.join("run/niobiumm/admin")).unwrap();
    std::fs::copy(r.env.root.join(run), crashed.root.join(run)).unwrap();
    let fired = arm("tombstone.intent", &r.env, &crashed);
    let _ = r
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    // The kept run directory's file is older than nothing the crash copy holds: a plain copy
    // stamps the copy's time on Linux (and keeps the original's on macOS), so the copied
    // witness files would otherwise read as written after the realm was set aside.
    std::fs::File::options()
        .write(true)
        .open(crashed.root.join(run))
        .unwrap()
        .set_modified(std::time::SystemTime::now())
        .unwrap();
    let rs = restart(crashed).await;
    started(&rs.env).await;
    let s = rs
        .admin
        .call("realm.status", json!({"realm": "shop"}))
        .await;
    assert_eq!(s["result"]["state"], "start_up_failed", "{s}");
    assert!(
        !disabled(&rs.env, &id),
        "nothing ran the set-aside realm's recovery"
    );
    let retiring = rs.env.lib(&format!("witness/{id}.intent.retiring"));
    assert!(retiring.exists(), "the unfinished member.disable is kept");

    let t = rs
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    ok("realm.tombstone", &t);
    assert!(!intent_open(&rs.env, &id));
    assert!(!retiring.exists());
    assert!(!rs.env.root.join(run).exists());
}

/// A copy of a set-aside realm's root, with its run directory, as a tombstone on it left it
/// when cut short after its commit.
async fn tombstoned_aside_cut_short() -> (Env, String) {
    let (r, id) = aside_with_an_unfinished_disable().await;
    let crashed = Env::new();
    let run = "run/niobiumm/admin/set-aside";
    std::fs::create_dir_all(crashed.root.join("run/niobiumm/admin")).unwrap();
    std::fs::copy(r.env.root.join(run), crashed.root.join(run)).unwrap();
    let fired = arm("tombstone.commit", &r.env, &crashed);
    let _ = r
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    assert!(intent_open(&crashed, &id));
    (crashed, id)
}

/// A tombstone of a set-aside realm cut short after its commit, with the run directory kept:
/// its record is newer than the set-aside file, so the next start releases the realm and
/// recovery finishes the clean-up.
#[tokio::test]
async fn a_tombstone_cut_short_after_its_commit_on_a_set_aside_realm_is_finished_at_the_next_start()
{
    let _g = SERIAL.lock().await;
    let (crashed, id) = tombstoned_aside_cut_short().await;
    let rs = restart(crashed).await;
    started(&rs.env).await;
    assert!(!intent_open(&rs.env, &id), "recovery finished the clean-up");
    assert!(!aside_names(&rs.env, &id));
    let h = ok("health", &rs.admin.call("health", json!({})).await);
    assert!(!h.to_string().contains("realm_start_up_failed"), "{h}");
}

/// The same with the record dated later than now (a clock that ran ahead): the realm stays set
/// aside.
#[tokio::test]
async fn an_intent_record_dated_in_the_future_keeps_a_tombstoned_realm_set_aside() {
    let _g = SERIAL.lock().await;
    let (crashed, id) = tombstoned_aside_cut_short().await;
    let ahead = std::time::SystemTime::now()
        .checked_add(std::time::Duration::from_secs(3600))
        .unwrap();
    std::fs::File::options()
        .write(true)
        .open(crashed.lib(&format!("witness/{id}.intent")))
        .unwrap()
        .set_modified(ahead)
        .unwrap();
    let rs = restart(crashed).await;
    started(&rs.env).await;
    assert!(intent_open(&rs.env, &id));
    assert!(aside_names(&rs.env, &id));
}

/// A tombstone of a set-aside realm that fails after its commit (the signer is down) still
/// releases the realm, so admin's tick can finish the clean-up.
#[tokio::test]
async fn a_tombstone_failing_after_its_commit_releases_the_set_aside_realm() {
    let _g = SERIAL.lock().await;
    let (r, id) = aside_with_an_unfinished_disable().await;
    let crashed = Env::new();
    common::crash::copy_root(&r.env, &crashed);
    let run = "run/niobiumm/admin/set-aside";
    std::fs::create_dir_all(crashed.root.join("run/niobiumm/admin")).unwrap();
    std::fs::copy(r.env.root.join(run), crashed.root.join(run)).unwrap();
    let (_signer, signer_rt) = crashed.start_killable_signer().await;
    let admin = crashed
        .start_admin(std::time::Duration::from_secs(30))
        .await;
    started(&crashed).await;
    assert!(aside_names(&crashed, &id));
    signer_rt.shutdown_background();
    let t = admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    assert!(t["error"].is_object(), "{t}");
    assert!(!aside_names(&crashed, &id), "the realm is released");
    let h = ok("health", &admin.call("health", json!({})).await);
    assert!(!h.to_string().contains("realm_start_up_failed"), "{h}");
}

/// A tombstoned realm set aside while its clean-up ran is no longer listed, so health says so
/// in an instance warning naming realm.retry_start_up.
#[tokio::test]
async fn a_set_aside_realm_that_is_no_longer_live_is_named_in_health() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let crashed = Env::new();
    let fired = arm("tombstone.commit", &l.env, &crashed);
    let _ = l
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let r = restart(crashed).await;
    started(&r.env).await;
    let h = ok("health", &r.admin.call("health", json!({})).await);
    let named = h["warnings"].as_array().unwrap().iter().any(|w| {
        w["code"] == "realm_start_up_failed"
            && w["message"].as_str().unwrap().contains(&id)
            && w["message"]
                .as_str()
                .unwrap()
                .contains("realm.retry_start_up")
    });
    assert!(named, "{h}");
    // Reported once: as an instance warning carrying its id, and in no realm's list.
    let reports: Vec<&serde_json::Value> = h["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["code"] == "realm_start_up_failed")
        .collect();
    assert_eq!(reports.len(), 1, "{h}");
    assert_eq!(reports[0]["realm_id"], id.as_str(), "{h}");
    assert!(
        !h["realms"].to_string().contains("realm_start_up_failed"),
        "{h}"
    );
}

/// restore.finalise on a set-aside realm whose open finalise stopped before its seal, with no
/// snapshot put back again, keeps the record and names realm.retry_start_up; once the
/// snapshot is put back again, it starts from the checks.
#[tokio::test]
async fn finalise_on_a_realm_set_aside_keeps_an_open_finalise_before_its_seal() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let crashed = Env::new();
    let fired = arm("finalise.keys_set", &r.env, &crashed);
    let _ = finalise(&r.admin, json!({"realm": "shop"})).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let rs = restart(crashed).await;
    started(&rs.env).await;
    let f = finalise(&rs.admin, json!({"realm": "shop"})).await;
    assert_eq!(f["error"]["code"], "conflict", "{f}");
    assert!(
        f["error"]["fix"]
            .as_str()
            .unwrap()
            .contains("realm.retry_start_up"),
        "{f}"
    );
    assert_eq!(intent_op(&rs.env, &id).as_deref(), Some("restore.finalise"));
    std::fs::copy(&snap, rs.env.store_path(&id)).unwrap();
    let _ = std::fs::remove_file(rs.env.store_path(&id).with_extension("sqlite-wal"));
    ok(
        "restore.finalise",
        &finalise(&rs.admin, json!({"realm": "shop"})).await,
    );
}

/// restore.finalise on a set-aside realm whose files read as ready names the way back.
#[tokio::test]
async fn finalise_on_a_ready_realm_still_set_aside_names_retry_start_up() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let crashed = Env::new();
    let fired = arm("admin.before_reply", &l.env, &crashed);
    let _ = l.admin.call("health", json!({})).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let r = restart(crashed).await;
    started(&r.env).await;
    let f = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(f["error"]["code"], "conflict", "{f}");
    assert!(
        f["error"]["fix"]
            .as_str()
            .unwrap()
            .contains("realm.retry_start_up"),
        "{f}"
    );
}

fn aside_names(env: &Env, id: &str) -> bool {
    std::fs::read_to_string(env.root.join("run/niobiumm/admin/set-aside"))
        .is_ok_and(|t| t.contains(id))
}

/// Starts `env`'s admin, waits for its start-up work, and stops it.
async fn start_and_stop(env: &Env) {
    let (admin, rt) = env.start_killable_admin().await;
    started(env).await;
    drop(admin);
    tokio::task::spawn_blocking(move || rt.shutdown_timeout(std::time::Duration::from_secs(10)))
        .await
        .unwrap();
}

/// A tombstoned realm set aside while its clean-up ran stays set aside at later starts, with
/// its clean-up record kept, until realm.retry_start_up.
#[tokio::test]
async fn a_realm_no_longer_live_with_its_clean_up_open_stays_set_aside() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let crashed = Env::new();
    let fired = arm("tombstone.commit", &l.env, &crashed);
    let _ = l
        .admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let _signer = crashed.start_signer().await;
    start_and_stop(&crashed).await;
    assert!(aside_names(&crashed, &id));
    let admin = crashed
        .start_admin(std::time::Duration::from_secs(30))
        .await;
    started(&crashed).await;
    assert!(
        aside_names(&crashed, &id),
        "the realm left the set-aside file"
    );
    assert!(
        intent_open(&crashed, &id),
        "the clean-up ran while set aside"
    );
    drop(admin);
}

/// A witness generation dated later than now (a clock that ran ahead) does not release a
/// realm set aside.
#[tokio::test]
async fn a_witness_generation_dated_in_the_future_keeps_a_realm_set_aside() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let crashed = Env::new();
    let fired = arm("admin.before_reply", &l.env, &crashed);
    let _ = l.admin.call("health", json!({})).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    ended_twice_in_recovery(&crashed, &id);
    let _signer = crashed.start_signer().await;
    start_and_stop(&crashed).await;
    assert!(aside_names(&crashed, &id));
    let ahead = std::time::SystemTime::now()
        .checked_add(std::time::Duration::from_secs(3600))
        .unwrap();
    std::fs::File::options()
        .write(true)
        .open(crashed.lib(&format!("witness/{id}.gen")))
        .unwrap()
        .set_modified(ahead)
        .unwrap();
    let admin = crashed
        .start_admin(std::time::Duration::from_secs(30))
        .await;
    started(&crashed).await;
    let s = ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "start_up_failed", "{s}");
}

/// A record moved aside for a tombstone that stopped before writing its own intent is put
/// back at the next start.
#[tokio::test]
async fn a_record_left_aside_without_an_intent_is_put_back_at_start() {
    let _g = SERIAL.lock().await;
    let (r, id) = aside_with_an_unfinished_disable().await;
    let crashed = Env::new();
    common::crash::copy_root(&r.env, &crashed);
    let run = "run/niobiumm/admin/set-aside";
    std::fs::create_dir_all(crashed.root.join("run/niobiumm/admin")).unwrap();
    std::fs::copy(r.env.root.join(run), crashed.root.join(run)).unwrap();
    let retiring = crashed.lib(&format!("witness/{id}.intent.retiring"));
    std::fs::rename(crashed.lib(&format!("witness/{id}.intent")), &retiring).unwrap();
    let rs = restart(crashed).await;
    started(&rs.env).await;
    assert!(!retiring.exists());
    assert_eq!(intent_op(&rs.env, &id).as_deref(), Some("member.disable"));
}

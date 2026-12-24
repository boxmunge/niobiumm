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
    // The next start runs the realm's recovery, which finishes the finalise.
    assert!(intent_open(&crashed, &id));
    drop(admin);
    tokio::task::spawn_blocking(move || rt.shutdown_timeout(std::time::Duration::from_secs(10)))
        .await
        .unwrap();
    let admin = crashed
        .start_admin(std::time::Duration::from_secs(30))
        .await;
    started(&crashed).await;
    assert!(!intent_open(&crashed, &id));
    let s = ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "ready", "{s}");
}

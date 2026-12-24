//! Admin's start-up work on the stores: the `starting` state while it runs after the socket
//! is bound, and a stop during it (contract §9.1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::*;
use nbm_testkit::{assert_error_envelope, assert_success_envelope};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(30);

fn note(env: &Env) -> PathBuf {
    env.root.join("run/niobiumm/admin/starting")
}

/// While it exists, the start-up work waits (a test-hooks build only).
fn hold(env: &Env) -> PathBuf {
    let p = env.root.join("run/niobiumm/admin/test-hold-start-up");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, b"").unwrap();
    p
}

async fn wait_gone(p: &std::path::Path) {
    let deadline = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
    while p.exists() {
        assert!(Instant::now() < deadline, "{} is still there", p.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn warning_codes(v: &Value) -> Vec<String> {
    v["result"]["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["code"].as_str().unwrap().to_owned())
        .collect()
}

/// After a start-up that ended before its work was done, admin serves first: until the work
/// is done every realm reports `starting`, health warns `admin_starting`, and an op that needs
/// the stores is refused with the retryable `admin_starting`. Then the realm is `ready`.
#[tokio::test]
async fn realms_report_starting_until_start_up_work_is_done() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    std::fs::create_dir_all(note(&env).parent().unwrap()).unwrap();
    std::fs::write(note(&env), b"").unwrap();
    let held = hold(&env);
    let admin = env.start_admin(LONG).await;

    let s = admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_success_envelope("realm.status", &s);
    assert_eq!(s["result"]["state"], "starting");
    let l = admin.call("realm.list", json!({})).await;
    assert_success_envelope("realm.list", &l);
    assert_eq!(l["result"]["realms"][0]["state"], "starting");
    let h = admin.call("health", json!({})).await;
    assert_success_envelope("health", &h);
    assert_eq!(h["result"]["realms"][0]["state"], "starting");
    assert!(warning_codes(&h).contains(&"admin_starting".to_owned()));
    for (op, args) in [
        ("export.snapshot", json!({"realm": "shop"})),
        ("restore.finalise", json!({"realm": "shop"})),
        ("journal.export", json!({})),
    ] {
        let r = admin.call(op, args).await;
        assert_error_envelope(&r);
        assert_eq!(r["error"]["code"], "admin_starting", "{op}: {r}");
    }
    assert!(note(&env).exists());

    std::fs::remove_file(&held).unwrap();
    wait_gone(&note(&env)).await;
    let s = admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_eq!(s["result"]["state"], "ready");
    let h = admin.call("health", json!({})).await;
    assert!(!warning_codes(&h).contains(&"admin_starting".to_owned()));
}

/// A stop during the start-up work ends it before the socket is bound and removes the note:
/// the next start does the work before it serves.
#[tokio::test]
async fn a_stop_during_start_up_work_leaves_no_note() {
    let env = Env::new();
    let _signer = env.start_signer().await;
    let held = hold(&env);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let running = tokio::spawn(nbm_admin::run(cfg, async {
        let _ = stopped.await;
    }));
    let deadline = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
    while !note(&env).exists() {
        assert!(Instant::now() < deadline, "start-up work never began");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("a stop ends the start-up work")
        .unwrap()
        .unwrap();
    assert!(!note(&env).exists());
    assert!(!env.root.join("run/niobiumm/admin/admin.sock").exists());

    std::fs::remove_file(&held).unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let _again = nbm_admin::Server::bind(cfg).await.unwrap();
    assert!(!note(&env).exists());
}

/// A stop while admin serves first, its start-up work unfinished, removes the note too.
#[tokio::test]
async fn a_stop_while_serving_first_leaves_no_note() {
    let env = Env::new();
    let _signer = env.start_signer().await;
    std::fs::create_dir_all(note(&env).parent().unwrap()).unwrap();
    std::fs::write(note(&env), b"").unwrap();
    let _held = hold(&env);
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let server = nbm_admin::Server::bind(cfg).await.unwrap();
    assert!(server.ctx().starting.is_on());
    server.serve_until(async {}).await.unwrap();
    assert!(!note(&env).exists());
}

/// Start-up work that fails while admin serves first keeps the note and every realm
/// `starting`, says why in `health`, and runs again until it succeeds.
#[tokio::test]
async fn failed_start_up_work_is_retried_and_realms_stay_starting() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    std::fs::create_dir_all(note(&env).parent().unwrap()).unwrap();
    std::fs::write(note(&env), b"").unwrap();
    let fail = env.root.join("run/niobiumm/admin/test-fail-start-up");
    std::fs::write(&fail, b"").unwrap();
    let admin = env.start_admin(LONG).await;
    // Several runs fail (the test-hooks build retries every 100 ms).
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s = admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_eq!(s["result"]["state"], "starting", "{s}");
    let h = admin.call("health", json!({})).await;
    let w = &h["result"]["warnings"];
    assert!(w.to_string().contains("failed and is retried"), "{w}");
    assert!(note(&env).exists());
    let r = admin.call("journal.export", json!({})).await;
    assert_eq!(r["error"]["code"], "admin_starting", "{r}");

    std::fs::remove_file(&fail).unwrap();
    wait_gone(&note(&env)).await;
    let s = admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_eq!(s["result"]["state"], "ready");
}

/// A start that ended during one realm's start-up step sets that realm aside: it reports
/// `start_up_failed` with a warning naming the step, its ops are refused except those that
/// replace or remove it, and the other realms come up and take their ops.
#[tokio::test]
async fn a_realm_whose_start_up_step_ended_admin_is_set_aside() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    std::fs::create_dir_all(note(&env).parent().unwrap()).unwrap();
    std::fs::write(note(&env), format!("doing recovery {SHOP}\n")).unwrap();
    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;

    let state = |v: &Value| v["result"]["state"].as_str().unwrap().to_owned();
    let shop = admin.call("realm.status", json!({"realm": "shop"})).await;
    let blog = admin.call("realm.status", json!({"realm": "blog"})).await;
    assert_eq!(
        (state(&shop), state(&blog)),
        ("start_up_failed".into(), "ready".into())
    );
    let h = admin.call("health", json!({})).await;
    assert!(
        !warning_codes(&h).contains(&"admin_starting".to_owned()),
        "{h}"
    );
    let realm = |slug: &str| {
        h["result"]["realms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["realm"] == slug)
            .unwrap()
            .clone()
    };
    let codes = |r: &Value| -> Vec<String> {
        r["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["code"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(codes(&realm("shop")).contains(&"realm_start_up_failed".to_owned()));
    assert!(!codes(&realm("blog")).contains(&"realm_start_up_failed".to_owned()));
    assert_eq!(realm("shop")["state"], "start_up_failed");

    let refused = admin.call("member.list", json!({"realm": "shop"})).await;
    assert_error_envelope(&refused);
    assert_eq!(refused["error"]["code"], "realm_not_ready", "{refused}");
    let served = admin.call("member.list", json!({"realm": "blog"})).await;
    assert_success_envelope("member.list", &served);
    // restore.finalise passes the gate: shop's store is live, so it isn't waiting for one.
    let f = admin
        .call("restore.finalise", json!({"realm": "shop"}))
        .await;
    assert_eq!(f["error"]["code"], "conflict", "{f}");
}

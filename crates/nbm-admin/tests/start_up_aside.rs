//! Setting a realm aside at start-up: only after two starts ended during its start-up work
//! before that work finished, with nothing else running while a realm's step is noted, and
//! with `realm.retry_start_up` as the way back.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod common;
use common::tick::{marker, pending, stage_user_created, touch};
use common::*;
use nbm_testkit::{assert_error_envelope, assert_success_envelope};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(30);

fn admin_dir(env: &Env) -> PathBuf {
    env.root.join("run/niobiumm/admin")
}

fn note(env: &Env) -> PathBuf {
    admin_dir(env).join("starting")
}

fn aside_file(env: &Env) -> PathBuf {
    admin_dir(env).join("set-aside")
}

/// Holds the start-up work at `point` while the returned file exists.
fn hold(env: &Env, point: &str) -> PathBuf {
    let p = admin_dir(env).join(format!("test-hold-{point}"));
    std::fs::create_dir_all(admin_dir(env)).unwrap();
    std::fs::write(&p, b"").unwrap();
    p
}

fn note_text(env: &Env) -> Option<String> {
    std::fs::read_to_string(note(env)).ok()
}

async fn wait_note(env: &Env, want: &str) {
    let deadline = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
    while note_text(env).as_deref() != Some(want) {
        assert!(
            Instant::now() < deadline,
            "the note is {:?}, not {want:?}",
            note_text(env)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_gone(p: &Path) {
    let deadline = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
    while p.exists() {
        assert!(Instant::now() < deadline, "{} is still there", p.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A start of admin on its own runtime, so the test can end it as a kill would: nothing
/// after that point runs (no stop path, no note removal).
fn start_killable(env: &Env) -> tokio::runtime::Runtime {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    rt.spawn(async move {
        let server = nbm_admin::Server::bind(cfg).await.unwrap();
        server.serve().await
    });
    rt
}

/// Ends that admin as a kill would, and waits until its tasks (and the locks they hold)
/// are gone.
async fn kill(rt: tokio::runtime::Runtime) {
    tokio::task::spawn_blocking(move || rt.shutdown_timeout(Duration::from_secs(10)))
        .await
        .unwrap();
}

async fn state_of(admin: &Admin, slug: &str) -> String {
    let s = admin.call("realm.status", json!({"realm": slug})).await;
    s["result"]["state"].as_str().unwrap().to_owned()
}

/// The state `registry.json` gives realm `id`, which is how front learns it.
fn registry_state(env: &Env, id: &str) -> String {
    let text = std::fs::read_to_string(env.lib("config/registry.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let found = v.to_string();
    let entry = v["slugs"]
        .as_object()
        .and_then(|m| m.values().find(|e| e["realm_id"] == id))
        .unwrap_or_else(|| panic!("{id} not in {found}"));
    entry["state"].as_str().unwrap().to_owned()
}

/// The realm ids `health` reports `realm_start_up_failed` for, one entry per report: a realm's
/// own warning, or an instance warning's `realm_id`.
fn start_up_failed_reports(h: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for r in h["result"]["realms"].as_array().unwrap() {
        for w in r["warnings"].as_array().unwrap() {
            if w["code"] == "realm_start_up_failed" {
                out.push(r["realm_id"].as_str().unwrap().to_owned());
            }
        }
    }
    for w in h["result"]["warnings"].as_array().unwrap() {
        if w["code"] == "realm_start_up_failed" {
            out.push(w["realm_id"].as_str().unwrap().to_owned());
        }
    }
    out
}

fn set_note(env: &Env, text: &str) {
    std::fs::create_dir_all(admin_dir(env)).unwrap();
    std::fs::write(note(env), text).unwrap();
}

#[tokio::test]
async fn a_realm_is_set_aside_only_after_two_starts_in_a_row_end_in_its_step() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    let held = hold(&env, &format!("flush-{SHOP}"));
    // First start: ends (as a kill would) during shop's flush.
    let rt = start_killable(&env);
    wait_note(&env, &format!("doing flush {SHOP} 0\n")).await;
    kill(rt).await;
    // Second start: serves first, runs the step again, and ends there again.
    let rt = start_killable(&env);
    wait_note(&env, &format!("doing flush {SHOP} 1\n")).await;
    kill(rt).await;
    assert!(!aside_file(&env).exists());
    std::fs::remove_file(&held).unwrap();

    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    assert_eq!(state_of(&admin, "blog").await, "ready");
    assert_eq!(
        std::fs::read_to_string(aside_file(&env)).unwrap(),
        format!("aside flush {SHOP}\n")
    );
    assert_eq!(registry_state(&env, SHOP), "awaiting_finalise");
    assert_eq!(registry_state(&env, BLOG), "ready");
}

#[tokio::test]
async fn one_end_in_a_step_then_the_step_finishing_sets_nothing_aside() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing migration {SHOP} 0\n"));
    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert!(!aside_file(&env).exists());
}

#[tokio::test]
async fn an_end_outside_any_realm_step_leaves_the_note_empty_and_sets_nothing_aside() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let migration = hold(&env, &format!("migration-{SHOP}"));
    let between = hold(&env, "between-steps");
    let rt = start_killable(&env);
    wait_note(&env, &format!("doing migration {SHOP} 0\n")).await;
    std::fs::remove_file(&migration).unwrap();
    wait_note(&env, "").await;
    // Held between the migrations and recovery: the note names no realm.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(note_text(&env).as_deref(), Some(""));
    kill(rt).await;
    std::fs::remove_file(&between).unwrap();

    let admin = env.start_admin(LONG).await;
    assert!(admin.ctx.starting.is_on() || !note(&env).exists());
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert!(!aside_file(&env).exists());
}

#[tokio::test]
async fn a_stop_while_serving_first_ends_the_start_up_work_before_the_note_goes() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    set_note(&env, "");
    let shop_hold = hold(&env, &format!("flush-{SHOP}"));
    let _blog_hold = hold(&env, &format!("flush-{BLOG}"));
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let server = nbm_admin::Server::bind(cfg).await.unwrap();
    wait_note(&env, &format!("doing flush {SHOP} 0\n")).await;
    server.serve_until(async {}).await.unwrap();
    assert!(!note(&env).exists());
    // Were the work still running, it would go on to blog's step and note it.
    std::fs::remove_file(&shop_hold).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!note(&env).exists(), "{:?}", note_text(&env));
}

#[tokio::test]
async fn the_flusher_and_reports_leave_the_stores_alone_while_start_up_work_runs() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    set_note(&env, "");
    let held = hold(&env, "start-up");
    let admin = env.start_admin(LONG).await;
    stage_user_created(&env, SHOP);
    touch(&env, SHOP);
    // The flusher polls every 2 s; it waits for the start-up work.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(pending(&env, SHOP), 1);
    assert!(marker(&env, SHOP).exists());
    let h = admin.call("health", json!({})).await;
    assert_success_envelope("health", &h);
    let shop = &h["result"]["realms"][0];
    assert_eq!(shop["state"], "starting");
    assert!(shop["store_schema"].is_null(), "{shop}");
    std::fs::remove_file(&held).unwrap();
    wait_gone(&note(&env)).await;
    assert_eq!(pending(&env, SHOP), 0);
}

#[tokio::test]
async fn retry_start_up_brings_a_realm_set_aside_back() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing recovery {SHOP} 1\n"));
    let (admin, rt) = env.start_killable_admin().await;
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    drop(admin);
    kill(rt).await;

    // Kept across restarts while the file stays.
    let (admin, rt) = env.start_killable_admin().await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    let h = admin.call("health", json!({})).await;
    assert_success_envelope("health", &h);
    // A live realm set aside is reported once, in its own warnings.
    assert_eq!(start_up_failed_reports(&h), vec![SHOP.to_owned()], "{h}");
    let w = h["result"]["realms"].to_string();
    assert!(w.contains("realm_start_up_failed"), "{w}");
    assert!(w.contains("realm.retry_start_up"), "{w}");
    assert!(!w.contains("retried automatically"), "{w}");
    let refused = admin.call("member.list", json!({"realm": "shop"})).await;
    assert_error_envelope(&refused);
    assert_eq!(refused["error"]["code"], "realm_not_ready", "{refused}");
    assert!(refused["error"]["fix"]
        .as_str()
        .unwrap()
        .contains("realm.retry_start_up"));
    let served = admin.call("member.list", json!({"realm": "blog"})).await;
    assert_success_envelope("member.list", &served);
    assert_eq!(registry_state(&env, SHOP), "awaiting_finalise");

    // Released for the next start: this admin still does no work on it.
    let r = admin.call("realm.retry_start_up", json!({})).await;
    assert_success_envelope("realm.retry_start_up", &r);
    assert_eq!(r["result"]["retried"], json!([SHOP]));
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    assert_eq!(
        std::fs::read_to_string(aside_file(&env)).unwrap(),
        format!("retry recovery {SHOP}\n")
    );
    assert_eq!(registry_state(&env, SHOP), "awaiting_finalise");
    let h = admin.call("health", json!({})).await;
    let w = h["result"]["realms"].to_string();
    assert!(w.contains("runs again at admin's next start"), "{w}");
    drop(admin);
    kill(rt).await;

    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert!(!aside_file(&env).exists());
    assert_eq!(registry_state(&env, SHOP), "ready");
    let again = admin.call("realm.retry_start_up", json!({})).await;
    assert_eq!(again["result"]["retried"], json!([]), "{again}");
}

/// A realm held aside while nothing new can be written in admin's run directory, so the
/// set-aside file is never written: front still learns from the registry that the realm is
/// not ready, and health reports it once.
#[tokio::test]
async fn a_realm_held_aside_without_its_file_is_not_ready_for_front() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing flush {BLOG} 1\n"));
    // Directories where admin writes its run-directory files before renaming them.
    for name in ["starting.new", "set-aside.new"] {
        std::fs::create_dir_all(admin_dir(&env).join(name)).unwrap();
    }
    let admin = env.start_admin(LONG).await;
    let end = Instant::now().checked_add(Duration::from_secs(20)).unwrap();
    while admin.ctx.starting.is_on() {
        assert!(Instant::now() < end, "start-up work never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state_of(&admin, "blog").await, "start_up_failed");
    assert!(!aside_file(&env).exists());
    assert_eq!(registry_state(&env, BLOG), "awaiting_finalise");
    assert_eq!(registry_state(&env, SHOP), "ready");
    let h = admin.call("health", json!({})).await;
    assert_eq!(start_up_failed_reports(&h), vec![BLOG.to_owned()], "{h}");
}

/// A start of admin on its own runtime that stops when the returned sender fires, as on
/// SIGTERM.
fn start_stoppable(env: &Env) -> (tokio::runtime::Runtime, tokio::sync::oneshot::Sender<()>) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    rt.spawn(async move {
        nbm_admin::run(cfg, async {
            let _ = rx.await;
        })
        .await
    });
    (rt, tx)
}

/// Two starts in a row stopped during a slow step, each ended by a kill before the stop
/// finished (as `docker stop` does after its timeout): the stop marks the note first, so
/// neither start is charged and the realm is not set aside. The first start runs its work
/// before serving, the second serves first.
#[tokio::test]
async fn stops_cut_short_by_a_kill_during_a_slow_step_set_nothing_aside() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let step = hold(&env, &format!("flush-{SHOP}"));
    let stopping = hold(&env, "stopping");
    for _ in 0..2 {
        let (rt, stop) = start_stoppable(&env);
        wait_note(&env, &format!("doing flush {SHOP} 0\n")).await;
        stop.send(()).unwrap();
        wait_note(&env, &format!("stopping flush {SHOP} 0\n")).await;
        kill(rt).await;
    }
    assert!(!aside_file(&env).exists());
    std::fs::remove_file(&step).unwrap();
    std::fs::remove_file(&stopping).unwrap();

    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert!(!aside_file(&env).exists());
}

/// A start that counted one end in shop's flush, stopped during blog's migration or between
/// steps and killed before the stop finished: the next start still holds that count, so one
/// more end in shop's start-up work sets shop aside.
#[tokio::test]
async fn a_stop_cut_short_keeps_a_count_wherever_it_lands() {
    for during_migration in [true, false] {
        let env = Env::new();
        let mut signer = env.start_signer().await;
        env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
            .await;
        env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
            .await;
        set_note(&env, &format!("doing flush {SHOP} 0\n"));
        let (point, running, stopped) = if during_migration {
            (
                format!("migration-{BLOG}"),
                format!("doing migration {BLOG} 0\n"),
                format!("stopping migration {BLOG} 0\n"),
            )
        } else {
            (
                "between-steps".to_owned(),
                String::new(),
                "stopping\n".to_owned(),
            )
        };
        let held = hold(&env, &point);
        let stopping = hold(&env, "stopping");
        let blog = hold(&env, &format!("migration-{BLOG}"));
        let (rt, stop) = start_stoppable(&env);
        wait_note(&env, &format!("doing migration {BLOG} 0\n")).await;
        if !during_migration {
            std::fs::remove_file(&blog).unwrap();
        }
        wait_note(&env, &running).await;
        stop.send(()).unwrap();
        wait_note(&env, &stopped).await;
        kill(rt).await;
        for h in [&held, &stopping, &blog] {
            let _ = std::fs::remove_file(h);
        }

        let flush = hold(&env, &format!("flush-{SHOP}"));
        let rt = start_killable(&env);
        wait_note(&env, &format!("doing flush {SHOP} 1\n")).await;
        kill(rt).await;
        std::fs::remove_file(&flush).unwrap();
        let admin = env.start_admin(LONG).await;
        wait_gone(&note(&env)).await;
        assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
        assert_eq!(state_of(&admin, "blog").await, "ready");
    }
}

/// A start that refuses to start after reading the note (its socket path holds a file that
/// is not a socket) exits with the earlier start's note as it was.
#[tokio::test]
async fn a_refused_start_leaves_the_earlier_note_unchanged() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let text = format!("doing flush {SHOP} 0\n");
    set_note(&env, &text);
    let sock = admin_dir(&env).join("admin.sock");
    std::fs::write(&sock, b"not a socket").unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    assert!(nbm_admin::Server::bind(cfg).await.is_err());
    assert_eq!(note_text(&env).as_deref(), Some(text.as_str()));
    assert!(
        !admin_dir(&env).join("ends").exists(),
        "the end is counted only as the work begins"
    );
    std::fs::remove_file(&sock).unwrap();
    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
}

#[tokio::test]
async fn tombstoning_a_realm_set_aside_releases_it() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing migration {SHOP} 1\n"));
    let admin = env.start_admin(LONG).await;
    wait_gone(&note(&env)).await;
    assert!(aside_file(&env).exists());
    let r = admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    assert_success_envelope("realm.tombstone", &r);
    assert!(!aside_file(&env).exists());
    assert_eq!(state_of(&admin, "blog").await, "ready");
}

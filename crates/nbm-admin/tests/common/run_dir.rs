//! admin's run directory in the start-up tests: the note, the set-aside file and the
//! test-hook holds.
use super::*;
use std::path::Path;
use std::time::{Duration, Instant};

pub fn admin_dir(env: &Env) -> PathBuf {
    env.root.join("run/niobiumm/admin")
}

pub fn note(env: &Env) -> PathBuf {
    admin_dir(env).join("starting")
}

pub fn aside_file(env: &Env) -> PathBuf {
    admin_dir(env).join("set-aside")
}

/// Holds admin at the test-hook `point` while the returned file exists.
pub fn hold(env: &Env, point: &str) -> PathBuf {
    let p = admin_dir(env).join(format!("test-hold-{point}"));
    std::fs::create_dir_all(admin_dir(env)).unwrap();
    std::fs::write(&p, b"").unwrap();
    p
}

pub fn note_text(env: &Env) -> Option<String> {
    std::fs::read_to_string(note(env)).ok()
}

pub fn set_note(env: &Env, text: &str) {
    std::fs::create_dir_all(admin_dir(env)).unwrap();
    std::fs::write(note(env), text).unwrap();
}

fn deadline() -> Instant {
    Instant::now().checked_add(Duration::from_secs(20)).unwrap()
}

pub async fn wait_note(env: &Env, want: &str) {
    let end = deadline();
    while note_text(env).as_deref() != Some(want) {
        assert!(
            Instant::now() < end,
            "the note is {:?}, not {want:?}",
            note_text(env)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn wait_gone(p: &Path) {
    let end = deadline();
    while p.exists() {
        assert!(Instant::now() < end, "{} is still there", p.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until `ctx`'s start-up work is no longer running.
pub async fn wait_started(ctx: &Ctx) {
    let end = deadline();
    while ctx.starting.is_on() {
        assert!(Instant::now() < end, "start-up work never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn state_of(admin: &Admin, slug: &str) -> String {
    let s = admin.call("realm.status", json!({"realm": slug})).await;
    s["result"]["state"].as_str().unwrap().to_owned()
}

pub fn ends_file(env: &Env) -> PathBuf {
    admin_dir(env).join("ends")
}

/// A start of admin on its own runtime, so the test can end it as a kill would: nothing
/// after that point runs (no stop path, no note removal).
pub fn start_killable(env: &Env) -> tokio::runtime::Runtime {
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
pub async fn kill(rt: tokio::runtime::Runtime) {
    tokio::task::spawn_blocking(move || rt.shutdown_timeout(Duration::from_secs(10)))
        .await
        .unwrap();
}

/// Starts admin held at `point`, waits until the note reads `want`, then ends it as a kill
/// would.
pub async fn end_at(env: &Env, point: &str, want: &str) {
    let held = hold(env, point);
    let rt = start_killable(env);
    wait_note(env, want).await;
    kill(rt).await;
    std::fs::remove_file(&held).unwrap();
}

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Crash simulation for recovery tests. At a named fault point the whole data tree is
//! copied to another root: exactly the files an abort at that point would leave. A second
//! signer and admin started on the copy then run start-up recovery, and the result is
//! compared with the original root after the op ran uninterrupted, through a normaliser
//! that ignores times, actors and hashes (everything else, secrets, ULIDs and kids
//! included, comes from the same run and must match exactly). A resumed finalise makes its
//! kids anew, so its tests compare through `nbm_testkit::view::normalise`.
use super::{Admin, Env};
use nbm_proto::SignerClient;
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The fault-point observer is process-wide: crash tests in one binary run one at a time.
pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const DATA: &str = "var/lib/niobiumm";

/// Copies a directory tree, directory modes included; each `-shm` is copied empty, so SQLite rebuilds its WAL index
/// from the WAL on open, as after a real crash (which keeps the file, admin's, but not its contents).
pub fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (src, dst) = (e.path(), to.join(e.file_name()));
        let t = e.file_type().unwrap();
        if t.is_dir() {
            copy_tree(&src, &dst);
        } else if t.is_file() && e.file_name().to_string_lossy().ends_with("-shm") {
            std::fs::write(&dst, b"").unwrap();
        } else if t.is_file() {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
    // Directory modes matter: admin refuses a marker directory that isn't 2770.
    std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
}

/// Copies `from`'s data tree into `to` (a fresh `Env`) now.
pub fn copy_root(from: &Env, to: &Env) {
    copy_tree(&from.root.join(DATA), &to.root.join(DATA));
}

/// Copies `from`'s data tree into `to` the first time `point` is reached.
pub fn arm(point: &'static str, from: &Env, to: &Env) -> Arc<AtomicBool> {
    let fired = Arc::new(AtomicBool::new(false));
    let (src, dst, flag) = (from.root.join(DATA), to.root.join(DATA), Arc::clone(&fired));
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name == point && !flag.swap(true, Ordering::SeqCst) {
            copy_tree(&src, &dst);
        }
    })));
    fired
}

pub fn disarm() {
    nbm_journal::fault::set_observer(None);
}

/// A crashed copy brought back up: its own signer, then admin (which recovers on start).
pub struct Restarted {
    pub env: Env,
    pub admin: Admin,
    _signer: SignerClient,
}

pub async fn restart(env: Env) -> Restarted {
    let signer = env.start_signer().await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    Restarted {
        env,
        admin,
        _signer: signer,
    }
}

/// Everything about one realm that recovery must get right (see `nbm_testkit::view`).
pub fn view(env: &Env, id: &str) -> Value {
    nbm_testkit::view::realm_view(&env.root, id)
}

/// The configuration, store head, witness head and journal tail agree; the chain verifies;
/// no intent is left.
pub fn assert_consistent(env: &Env, id: &str) {
    nbm_testkit::view::assert_consistent(&env.root, id);
}

/// The live root after the op, and the crashed copy after recovery, are the same realm.
pub fn assert_same(uninterrupted: &Env, recovered: &Env, id: &str) {
    assert_consistent(recovered, id);
    assert_eq!(view(uninterrupted, id), view(recovered, id));
}

/// `assert_same` with random tokens numbered by first appearance.
pub fn assert_same_normalised(uninterrupted: &Env, recovered: &Env, id: &str) {
    assert_consistent(recovered, id);
    let norm = |e| nbm_testkit::view::normalise(&view(e, id));
    assert_eq!(norm(uninterrupted), norm(recovered));
}

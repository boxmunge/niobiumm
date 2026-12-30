#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Helpers for the flusher and tick tests: a context on a root with a clock the test moves,
//! rows staged the way `front` stages them, and journal readers.
use super::{rid, Env};
use nbm_admin::ctx::{RealmTable, SignerHandle};
use nbm_admin::locks::RealmLocks;
use nbm_admin::paths::Paths;
use nbm_admin::{dispatch, Ctx};
use nbm_store::{open_store, outbox, OpenMode};
use nbm_types::Clock;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const USER: &str = "01jf0000000000000000000010";

/// A clock the test moves.
#[derive(Clone)]
pub struct Moving(pub Arc<AtomicI64>);

impl Moving {
    pub fn at(t: i64) -> Self {
        Self(Arc::new(AtomicI64::new(t)))
    }
    pub fn set(&self, t: i64) {
        self.0.store(t, Ordering::SeqCst);
    }
}

impl Clock for Moving {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A context as admin builds it, without the socket and without the background tasks.
/// The signer must be running; no admin may hold the instance journal.
pub async fn ctx_for(env: &Env, clock: Moving) -> Ctx {
    let paths = Paths::new(env.root.clone());
    Ctx {
        config_lock: tokio::sync::Mutex::new(()),
        signer: SignerHandle::connect(paths.clone(), env.uid, Duration::from_secs(5))
            .await
            .unwrap(),
        realms: RealmTable::load(&paths).unwrap(),
        paths,
        clock: Arc::new(clock),
        locks: RealmLocks::default(),
        pool: nbm_store::Pool::new(),
        starting: Default::default(),
        parked: Default::default(),
        finalising: Default::default(),
        exports: Default::default(),
    }
}

pub async fn call(ctx: &Ctx, op: &str, args: Value) -> Value {
    let line = super::req(op, args).to_string();
    let req = nbm_admin::envelope::parse_request(line.as_bytes()).unwrap();
    dispatch(ctx, req).await
}

/// Stages raw bytes in the realm's outbox, as `front` does (no `seq`, no journal).
pub fn stage_raw(env: &Env, id: &str, bytes: &[u8]) {
    // Front opens a store only once admin has made its `-wal` and `-shm`.
    drop(open_store(&env.store_path(id), &rid(id), OpenMode::Admin));
    let mut store = open_store(&env.store_path(id), &rid(id), OpenMode::Front).unwrap();
    store
        .write_tx(|tx| outbox::stage(tx, bytes).map(|_| ()))
        .unwrap();
}

/// Stages one well-formed `user.created` event.
pub fn stage_user_created(env: &Env, id: &str) {
    let row = json!({"event": "user.created", "subject": {"user_id": USER},
        "claimed_at": super::NOW, "claimed_actor": {"kind": "system"}});
    stage_raw(env, id, row.to_string().as_bytes());
}

pub fn pending(env: &Env, id: &str) -> i64 {
    rusqlite::Connection::open(env.store_path(id))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM journal_outbox", [], |r| r.get(0))
        .unwrap()
}

/// The journal's lines as JSON.
pub fn journal(env: &Env, id: &str) -> Vec<Value> {
    std::fs::read_to_string(env.journal_path(id))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

pub fn events(env: &Env, id: &str) -> Vec<String> {
    journal(env, id)
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_owned())
        .collect()
}

pub fn marker(env: &Env, name: &str) -> std::path::PathBuf {
    let dir = env.lib("data/outbox-pending");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

pub fn touch(env: &Env, name: &str) {
    std::fs::write(marker(env, name), b"").unwrap();
}

/// The configuration file's keys as `(kid, state)`.
pub fn config_keys(env: &Env, id: &str) -> Vec<(String, String)> {
    let v: Value =
        serde_json::from_slice(&std::fs::read(env.lib(&format!("config/{id}.json"))).unwrap())
            .unwrap();
    v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            (
                k["kid"].as_str().unwrap().to_owned(),
                k["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

pub async fn signer_kids(ctx: &Ctx, id: &str) -> Vec<String> {
    let r = ctx
        .signer
        .call(nbm_proto::SignerRequest::KeyList { realm_id: rid(id) })
        .await
        .unwrap();
    r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect()
}

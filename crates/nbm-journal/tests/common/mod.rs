#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
//! Shared fixtures for the journal tests.
use nbm_journal::{commit, Actor, CommitCtx, Event, IntentExtra, JournalFile, OpCommit};
use nbm_store::{create_store, open_store, outbox, OpenMode, Store, StoreError};
use nbm_types::{Clock, RealmId};
use serde_json::{json, Value};
use std::path::PathBuf;
use tempfile::TempDir;

pub const RID: &str = "rlm_01jf0000000000000000000000";
pub const UID: &str = "01jf0000000000000000000001";
pub const NOW: i64 = 1_766_140_800;

pub fn rid() -> RealmId {
    RealmId::parse(RID).unwrap()
}

pub struct FixedClock(pub i64);
impl Clock for FixedClock {
    fn now(&self) -> i64 {
        self.0
    }
}

pub struct Env {
    pub root: PathBuf,
    _dir: Option<TempDir>,
    pub journal: PathBuf,
    pub witness: PathBuf,
    pub store: PathBuf,
    pub rid: RealmId,
}

impl Env {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Self::in_existing(dir.path().canonicalize().unwrap());
        env._dir = Some(dir);
        env
    }

    /// The fixture layout under an existing root, which this `Env` does not own.
    pub fn in_existing(root: PathBuf) -> Self {
        let journal_dir = root.join("journal");
        let witness = root.join("witness");
        let data = root.join("data");
        for d in [&journal_dir, &witness, &data] {
            std::fs::create_dir_all(d).unwrap();
        }
        Self {
            journal: journal_dir.join(format!("{RID}.jsonl")),
            witness,
            store: data.join(format!("{RID}.sqlite")),
            rid: rid(),
            root,
            _dir: None,
        }
    }

    pub fn open_store(&self) -> Store {
        open_store(&self.store, &rid(), OpenMode::Admin).unwrap()
    }

    /// A realm as creation leaves it: `realm.created` (seq 1) and `realm.applied` (seq 2).
    pub fn create_realm(&self) -> (JournalFile, Store) {
        create_store(&self.store, &rid(), [7; 32]).unwrap();
        let mut store = self.open_store();
        let mut jf = JournalFile::create(&self.journal).unwrap();
        let lines = vec![
            (
                Event::RealmCreated,
                json!({"slug": "shop", "auth_host": "auth.example.com"}),
                json!({}),
            ),
            (
                Event::RealmApplied,
                json!({"revision": 1, "config": {"roles": []}}),
                json!({}),
            ),
        ];
        run_op(self, &mut jf, &mut store, "realm.create", lines);
        (jf, store)
    }
}

fn no_effects(_: &rusqlite::Transaction) -> Result<(), StoreError> {
    Ok(())
}

pub fn ctx<'a>(env: &'a Env, jf: &'a mut JournalFile, clock: &'a FixedClock) -> CommitCtx<'a> {
    CommitCtx {
        journal: jf,
        realm_id: &env.rid,
        witness_dir: &env.witness,
        clock,
        actor: Actor::Socket("operator:test"),
    }
}

pub fn run_op(
    env: &Env,
    jf: &mut JournalFile,
    store: &mut Store,
    name: &str,
    lines: Vec<(Event, Value, Value)>,
) -> nbm_store::Head {
    let clock = FixedClock(NOW);
    let mut c = ctx(env, jf, &clock);
    let op = OpCommit {
        name,
        store_effects: &no_effects,
        admin_lines: lines,
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    commit(&mut c, store, Some(op)).unwrap()
}

pub fn flush(env: &Env, jf: &mut JournalFile, store: &mut Store, now: i64) -> nbm_store::Head {
    let clock = FixedClock(now);
    let mut c = ctx(env, jf, &clock);
    commit(&mut c, store, None).unwrap()
}

pub fn stage(store: &mut Store, v: &Value) {
    stage_raw(store, &serde_json::to_vec(v).unwrap());
}

pub fn stage_raw(store: &mut Store, bytes: &[u8]) {
    store
        .write_tx(|tx| outbox::stage(tx, bytes).map(|_| ()))
        .unwrap();
}

pub fn outbox_len(store: &mut Store) -> usize {
    store
        .write_tx(|tx| outbox::read(tx, 100_000))
        .unwrap()
        .len()
}

pub fn store_head(store: &mut Store) -> nbm_store::Head {
    store.write_tx(nbm_store::meta::get).unwrap().journal_head
}

pub fn role_assigned() -> Value {
    json!({
        "event": "role.assigned",
        "subject": {"user_id": UID, "role": "member"},
        "claimed_at": 1_766_140_799,
        "claimed_actor": {"kind": "user", "id": UID}
    })
}

pub fn read_lines(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

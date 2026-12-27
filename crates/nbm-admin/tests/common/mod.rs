#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Fixtures: a temp root, a real in-process signer, realms built the way admin will build
//! them, and a socket client.
pub mod apply;
pub mod crash;
pub mod restore;
pub mod run_dir;
pub mod tick;
pub mod views;

use nbm_admin::{AdminConfig, Ctx, Server};
use nbm_journal::{
    commit, Actor, CommitCtx, Event, InstanceJournal, IntentExtra, JournalFile, OpCommit,
};
use nbm_jws::PublicJwk;
use nbm_proto::{SignerClient, SignerRequest};
use nbm_signer::SignerConfig;
use nbm_store::{
    create_store, open_store, write_config, ClientEntry, ClientKind, KeyEntry, KeyState, OpenMode,
    RealmConfig, RealmSettings, RoleEntry, RoleState, StoreError,
};
use nbm_types::{Brand, ClientId, Clock, Host, Label, RealmId, RealmSlug, RoleName};
use serde_json::{json, Value};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub const NOW: i64 = 1_766_140_800;
pub const SHOP: &str = "rlm_01jf0000000000000000000000";
pub const BLOG: &str = "rlm_01jf0000000000000000000001";
pub const STRANGER: &str = "rlm_01jf0000000000000000000009";
pub const GEN: [u8; 32] = [0xab; 32];

pub struct FixedClock(pub i64);
impl Clock for FixedClock {
    fn now(&self) -> i64 {
        self.0
    }
}

pub fn rid(s: &str) -> RealmId {
    RealmId::parse(s).unwrap()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub struct Env {
    pub dir: TempDir,
    pub root: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Default)]
pub struct RealmOpts {
    pub brand: Option<Value>,
}

impl Env {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for d in [
            "data/realms",
            "config",
            "journal",
            "witness",
            "keys",
            "export",
        ] {
            std::fs::create_dir_all(root.join("var/lib/niobiumm").join(d)).unwrap();
        }
        let meta = std::fs::metadata(&root).unwrap();
        Self {
            dir,
            root,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }

    pub fn lib(&self, rel: &str) -> PathBuf {
        self.root.join("var/lib/niobiumm").join(rel)
    }

    pub fn store_path(&self, id: &str) -> PathBuf {
        self.lib(&format!("data/realms/{id}.sqlite"))
    }

    pub fn journal_path(&self, id: &str) -> PathBuf {
        self.lib(&format!("journal/{id}.jsonl"))
    }

    /// Starts the real signer on this root and returns a client for setting realms up.
    pub async fn start_signer(&self) -> SignerClient {
        let cfg = SignerConfig {
            root: self.root.clone(),
            front_uid: self.uid,
            admin_uid: self.uid,
            gid: self.gid,
        };
        tokio::spawn(nbm_signer::run(cfg, std::future::pending()));
        SignerClient::connect(&self.root.join("run/niobiumm/signer/signer.sock"), self.uid)
            .await
            .unwrap()
    }

    /// Like `start_signer`, but the signer lives on its own runtime so the test can kill it
    /// (and every connection it holds) with `shutdown_background`.
    pub async fn start_killable_signer(&self) -> (SignerClient, tokio::runtime::Runtime) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cfg = SignerConfig {
            root: self.root.clone(),
            front_uid: self.uid,
            admin_uid: self.uid,
            gid: self.gid,
        };
        rt.spawn(nbm_signer::run(cfg, std::future::pending()));
        let client =
            SignerClient::connect(&self.root.join("run/niobiumm/signer/signer.sock"), self.uid)
                .await
                .unwrap();
        (client, rt)
    }

    /// Journals a refused staged row for `id` at admin-clock time `at` (admin not running).
    pub fn refuse_at(&self, id: &str, at: i64) {
        let realm_id = rid(id);
        let mut store = open_store(&self.store_path(id), &realm_id, OpenMode::Admin).unwrap();
        store
            .write_tx(|tx| nbm_store::outbox::stage(tx, b"{not json").map(|_| ()))
            .unwrap();
        let mut jf = JournalFile::open(&self.journal_path(id)).unwrap();
        let clock = FixedClock(at);
        let mut c = CommitCtx {
            journal: &mut jf,
            realm_id: &realm_id,
            witness_dir: &self.lib("witness"),
            clock: &clock,
            actor: Actor::System,
        };
        commit(&mut c, &mut store, None).unwrap();
    }

    pub fn instance(&self) -> InstanceJournal {
        let p = self.lib("journal/instance.jsonl");
        if p.exists() {
            InstanceJournal::open(&p).unwrap()
        } else {
            InstanceJournal::create(&p).unwrap()
        }
    }

    /// Creates a complete, consistent realm: instance entry, signer keys, store, journal,
    /// witness and configuration. Must run while admin is not holding the instance journal.
    pub async fn make_realm(
        &self,
        signer: &mut SignerClient,
        id: &str,
        slug: &str,
        opts: RealmOpts,
    ) {
        let realm_id = rid(id);
        let host = Host::parse("auth.example.com").unwrap();
        let slug_t = RealmSlug::parse(slug).unwrap();
        self.instance()
            .append_created(NOW, &Actor::Socket("test"), &realm_id, &slug_t, &host)
            .unwrap();
        let issuer = format!("https://auth.example.com/r/{slug}");
        signer
            .call(SignerRequest::RealmRegister {
                realm_id,
                issuer: issuer.clone(),
            })
            .await
            .unwrap();
        let mut kids = Vec::new();
        for _ in 0..2 {
            let r = signer
                .call(SignerRequest::KeyGenerate { realm_id })
                .await
                .unwrap();
            let jwk: PublicJwk = serde_json::from_value(r["public_jwk"].clone()).unwrap();
            kids.push(jwk);
        }
        signer
            .call(SignerRequest::KeyActivate {
                realm_id,
                kid: kids[0].kid.clone(),
            })
            .await
            .unwrap();
        let key = |jwk: &PublicJwk, state, activated| KeyEntry {
            kid: jwk.kid.clone(),
            public_jwk: jwk.clone(),
            state,
            created_at: 1_766_000_000,
            activated_at: activated,
            retiring_at: None,
            retired_at: None,
        };
        let brand = opts
            .brand
            .map_or_else(Brand::default, |b| Brand::from_value(&b, "/brand").unwrap());
        let cfg = RealmConfig {
            realm: RealmSettings {
                realm_id,
                slug: slug_t,
                auth_host: host,
                issuer,
                display_name: format!("{slug} realm"),
                idle_seconds: 864_000,
                absolute_seconds: 2_592_000,
                brand,
                revision: 4,
                created_at: 1_766_000_000,
                limits: None,
            },
            roles: vec![RoleEntry {
                name: RoleName::parse("admin").unwrap(),
                state: RoleState::Active,
                disabled_at: None,
                created_at: 1_766_000_000,
            }],
            clients: vec![
                ClientEntry {
                    client_id: ClientId::parse("cl_01jf0000000000000000000002").unwrap(),
                    label: Some(Label::parse("web").unwrap()),
                    kind: ClientKind::App,
                    secret_hash: None,
                    prev_secret_hash: None,
                    prev_valid_until: None,
                    secret_rotated_at: None,
                    secrets_invalidated: false,
                    redirect_uris: vec![],
                    post_logout_redirect_uris: vec![],
                    allowed_roles: vec![],
                    enrolment: None,
                },
                ClientEntry {
                    client_id: ClientId::parse("cl_01jf0000000000000000000003").unwrap(),
                    label: None,
                    kind: ClientKind::Gate,
                    secret_hash: None,
                    prev_secret_hash: None,
                    prev_valid_until: None,
                    secret_rotated_at: None,
                    secrets_invalidated: false,
                    redirect_uris: vec![],
                    post_logout_redirect_uris: vec![],
                    allowed_roles: vec![],
                    enrolment: None,
                },
            ],
            gate_routes: vec![],
            keys: vec![
                key(&kids[0], KeyState::Active, Some(1_766_000_100)),
                key(&kids[1], KeyState::Next, None),
            ],
        };
        write_config(&self.lib("config"), &cfg).unwrap();
        create_store(&self.store_path(id), &realm_id, GEN).unwrap();
        let mut store = open_store(&self.store_path(id), &realm_id, OpenMode::Admin).unwrap();
        let mut jf = JournalFile::create(&self.journal_path(id)).unwrap();
        let clock = FixedClock(NOW);
        let mut c = CommitCtx {
            journal: &mut jf,
            realm_id: &realm_id,
            witness_dir: &self.lib("witness"),
            clock: &clock,
            actor: Actor::Socket("test"),
        };
        let effects = |_: &rusqlite::Transaction| -> Result<(), StoreError> { Ok(()) };
        let op = OpCommit {
            name: "realm.create",
            store_effects: &effects,
            admin_lines: vec![
                (
                    Event::RealmCreated,
                    json!({"slug": slug, "auth_host": "auth.example.com"}),
                    json!({}),
                ),
                (
                    Event::RealmApplied,
                    json!({"revision": 1, "config": {"roles": []}}),
                    json!({}),
                ),
            ],
            intent_extra: IntentExtra::default(),
            after_intent: None,
            finalise: false,
            lines_from_effects: None,
        };
        commit(&mut c, &mut store, Some(op)).unwrap();
        // As admin leaves a store it stopped with cleanly: the main file alone holds it.
        store.checkpoint_truncate().unwrap();
        nbm_journal::write_gen(&self.lib("witness"), &realm_id, GEN).unwrap();
    }

    /// Binds admin on this root, serves it in the background and returns its handle.
    pub async fn start_admin(&self, idle: Duration) -> Admin {
        let mut cfg = AdminConfig::new(self.root.clone(), self.uid);
        cfg.idle = idle;
        let server = Server::bind(cfg).await.unwrap();
        let ctx = server.ctx();
        let recovery = server
            .recovery()
            .recovered
            .iter()
            .map(|(id, op, out)| (id.to_string(), op.clone(), outcome_name(out).to_owned()))
            .collect();
        tokio::spawn(server.serve());
        Admin {
            sock: self.root.join("run/niobiumm/admin/admin.sock"),
            ctx,
            recovery,
        }
    }
}

pub struct Admin {
    pub sock: PathBuf,
    pub ctx: Arc<Ctx>,
    /// Start-up recovery's report: `(realm_id, op, outcome)`.
    pub recovery: Vec<(String, String, String)>,
}

impl Env {
    /// Like `start_admin`, but admin lives on its own runtime so the test can stop it (its
    /// flusher, tick and locks included) with `shutdown_background` and start another.
    pub async fn start_killable_admin(&self) -> (Admin, tokio::runtime::Runtime) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cfg = AdminConfig::new(self.root.clone(), self.uid);
        let server = rt.spawn(Server::bind(cfg)).await.unwrap().unwrap();
        let ctx = server.ctx();
        rt.spawn(server.serve());
        let admin = Admin {
            sock: self.root.join("run/niobiumm/admin/admin.sock"),
            ctx,
            recovery: Vec::new(),
        };
        (admin, rt)
    }
}

pub fn outcome_name(o: &nbm_admin::Outcome) -> &'static str {
    match o {
        nbm_admin::Outcome::RolledForward => "rolled_forward",
        nbm_admin::Outcome::Discarded => "discarded",
        nbm_admin::Outcome::Unresolved(_) => "unresolved",
        nbm_admin::Outcome::Refused(_) => "refused",
    }
}

impl Admin {
    pub async fn connect(&self) -> Conn {
        let s = UnixStream::connect(&self.sock).await.unwrap();
        let (r, w) = s.into_split();
        Conn {
            r: BufReader::new(r),
            w,
        }
    }

    /// One request on a fresh connection.
    pub async fn call(&self, op: &str, args: Value) -> Value {
        let mut c = self.connect().await;
        c.send(&req(op, args)).await;
        c.recv().await
    }
}

pub struct Conn {
    pub r: BufReader<tokio::net::unix::OwnedReadHalf>,
    pub w: tokio::net::unix::OwnedWriteHalf,
}

impl Conn {
    pub async fn send(&mut self, v: &Value) {
        self.send_raw(v.to_string().as_bytes()).await;
    }

    pub async fn send_raw(&mut self, line: &[u8]) {
        self.w.write_all(line).await.unwrap();
        self.w.write_all(b"\n").await.unwrap();
    }

    pub async fn recv(&mut self) -> Value {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(10), self.r.read_until(b'\n', &mut buf))
            .await
            .expect("reply within 10 s")
            .unwrap();
        assert!(n > 0, "connection closed without a reply");
        serde_json::from_slice(&buf).unwrap()
    }

    /// True when the server has closed the connection (EOF within `within`).
    pub async fn closed_within(&mut self, within: Duration) -> bool {
        let mut b = [0u8; 1];
        matches!(
            tokio::time::timeout(within, self.r.read(&mut b)).await,
            Ok(Ok(0))
        )
    }
}

pub fn req(op: &str, args: Value) -> Value {
    json!({"v": 1, "id": "t1", "op": op, "actor": "operator:test", "args": args})
}

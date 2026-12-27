//! A temp root with one ready realm (`shop` on `auth.example.com`, gate host
//! `app.example.com`) and an `AppState` over it.
#![allow(clippy::unwrap_used)]
use crate::cache::fixtures::create_store;
use crate::cache::fixtures::{realm, sample_config, REALM_A};
use crate::http::state::AppState;
use crate::log::{Captured, Logger};
use crate::FrontConfig;
use axum::body::Body;
use axum::http::Request;
use nbm_store::witness::write_gen;
use nbm_store::{write_config, write_registry, RealmConfig, Registry};
use nbm_types::paths::Paths;
use nbm_types::{Host, RealmId, SystemClock};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const AUTH: &str = "auth.example.com";
pub const GATE: &str = "app.example.com";
pub const GEN: [u8; 32] = [0x5a; 32];

pub struct Env {
    pub _root: tempfile::TempDir,
    pub paths: Paths,
    pub id: RealmId,
    pub config: RealmConfig,
}

impl Env {
    /// The realm's files on disk; the registry is built from `registry_cfg`.
    pub fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::new(root.path().canonicalize().unwrap());
        for d in [
            paths.config_dir(),
            paths.stores_dir(),
            paths.witness_dir(),
            paths.proxy_token().parent().unwrap().to_path_buf(),
            paths.signer_dir(),
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(paths.proxy_token(), format!("{TOKEN}\n")).unwrap();
        let id = realm(REALM_A);
        let config = sample_config(REALM_A, "shop", AUTH, &[GATE]);
        write_config(&paths.config_dir(), &config).unwrap();
        create_store(&paths.store(&id), &id, GEN).unwrap();
        sync_config_copy(&paths.store(&id), &config);
        write_gen(&paths.witness_dir(), &id, GEN).unwrap();
        let env = Self {
            _root: root,
            paths,
            id,
            config,
        };
        env.write_registry(&env.config.clone());
        env
    }

    pub fn write_registry(&self, cfg: &RealmConfig) {
        let reg = Registry::build(std::slice::from_ref(cfg), &[]).unwrap();
        write_registry(&self.paths.config_dir(), &reg).unwrap();
    }

    /// A registry that names `auth` as the realm's auth host, whatever the configuration says.
    pub fn registry_with_auth(&self, auth: &str) {
        let mut c = self.config.clone();
        c.realm.auth_host = Host::parse(auth).unwrap();
        self.write_registry(&c);
    }

    pub fn front_config(&self) -> FrontConfig {
        FrontConfig {
            root: self.paths.root().to_path_buf(),
            signer_uid: 0,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            signer_window: Duration::from_secs(5),
            idle_close: Duration::from_secs(300),
            clock: Arc::new(SystemClock),
            #[cfg(feature = "test-hooks")]
            conformance: Default::default(),
        }
    }

    pub fn state(&self) -> (AppState, Captured) {
        let (log, cap) = Logger::capture();
        (AppState::new(&self.front_config(), log).unwrap(), cap)
    }
}

/// A proxied request: token, one `X-Forwarded-For`, `https`, and `host`.
/// Sets the store's `config_copy` revision to `cfg`'s, as admin's commit of `cfg` would.
pub fn sync_config_copy(store: &std::path::Path, cfg: &RealmConfig) {
    let c = nbm_testkit::raw_store(store).unwrap();
    c.execute(
        "UPDATE config_copy SET revision = ?1",
        [i64::try_from(cfg.realm.revision).unwrap()],
    )
    .unwrap();
}

pub fn proxied(method: &str, uri: &str, host: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("host", host)
        .header("x-idp-proxy", TOKEN)
        .header("x-forwarded-for", "192.0.2.10")
        .header("x-forwarded-proto", "https")
}

pub fn req(uri: &str, host: &str) -> Request<Body> {
    proxied("GET", uri, host).body(Body::empty()).unwrap()
}

pub async fn body(r: axum::response::Response) -> String {
    let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    String::from_utf8(b.to_vec()).unwrap()
}

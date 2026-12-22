#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Helpers for the `realm.apply` and `asset.put` tests: a running signer and admin on an
//! empty root, request builders and readers of the files admin writes.
use super::{Admin, Env};
use base64::Engine;
use nbm_proto::SignerClient;
use nbm_testkit::{assert_error_envelope, assert_success_envelope};
use serde_json::{json, Value};
use std::time::Duration;

pub struct Live {
    pub env: Env,
    pub admin: Admin,
    _signer: SignerClient,
}

/// A fresh root with the signer and admin running and no realms.
pub async fn live() -> Live {
    let env = Env::new();
    let signer = env.start_signer().await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    Live {
        env,
        admin,
        _signer: signer,
    }
}

/// A root whose `shop` store is a v1 snapshot put back in place of the live store: an older
/// schema that is also a restore. Returns the root (nothing running) and the realm id.
pub async fn placed_back_v1_snapshot() -> (Env, String) {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = ok(
        "export.snapshot",
        &l.admin
            .call("export.snapshot", json!({"realm": "shop"}))
            .await,
    );
    let copy = l
        .env
        .lib(&format!("export/{}", r["file"].as_str().unwrap()));
    nbm_testkit::seed::downgrade_to_v1(&copy);
    let env = Env::new();
    super::crash::copy_root(&l.env, &env);
    let store = env.store_path(&id);
    for p in [
        store.with_extension("sqlite-wal"),
        store.with_extension("sqlite-shm"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    std::fs::copy(&copy, &store).unwrap();
    (env, id)
}

pub fn client(label: &str, redirect: &[&str], roles: &[&str], routes: Value) -> Value {
    json!({"label": label, "redirect_uris": redirect, "post_logout_redirect_uris": [],
           "allowed_roles": roles, "gate_routes": routes})
}

/// The spec most tests start from: two roles and one confidential client with a gate route.
pub fn shop_spec() -> Value {
    json!({
        "auth_host": "auth.example.com",
        "display_name": "Shop",
        "roles": ["admin", "member"],
        "clients": [client("shop", &["https://shop.example.com/auth/callback"], &["admin", "member"],
            json!([{"host": "shop.example.com", "route_id": "web-admin", "roles": ["admin"]}]))]
    })
}

pub fn args(realm: &str, rev: u64, spec: Value, mint_for: Option<&str>) -> Value {
    let mut a = json!({"realm": realm, "expected_revision": rev, "spec": spec});
    if let Some(m) = mint_for {
        a["mint_for"] = json!(m);
    }
    a
}

pub fn ok(op: &str, v: &Value) -> Value {
    assert_success_envelope(op, v);
    v["result"].clone()
}

/// The refusal's `(code, field)`.
pub fn refused(v: &Value) -> (String, Option<String>) {
    assert_error_envelope(v);
    let e = &v["error"];
    (
        e["code"].as_str().unwrap().to_owned(),
        e["field"].as_str().map(str::to_owned),
    )
}

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A distinct "PNG" for each `n`: the signature is all `asset.put` looks at.
pub fn png(n: u32) -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    b.extend_from_slice(&n.to_be_bytes());
    b
}

impl Live {
    pub async fn apply(&self, a: Value) -> Value {
        self.admin.call("realm.apply", a).await
    }

    /// Creates `shop` from `shop_spec`, minting its secret; returns the result.
    pub async fn create_shop(&self) -> Value {
        ok(
            "realm.apply",
            &self.apply(args("shop", 0, shop_spec(), Some("shop"))).await,
        )
    }

    pub async fn status(&self, slug: &str) -> Value {
        ok(
            "realm.status",
            &self
                .admin
                .call("realm.status", json!({"realm": slug}))
                .await,
        )
    }

    /// Stores an image and returns its hash.
    pub async fn put(&self, slug: &str, bytes: &[u8]) -> String {
        let r = ok(
            "asset.put",
            &self
                .admin
                .call("asset.put", json!({"realm": slug, "data": b64(bytes)}))
                .await,
        );
        r["sha256"].as_str().unwrap().to_owned()
    }

    /// `(event, details)` of every audit row in the realm's store, in order.
    pub fn audit(&self, realm_id: &str) -> Vec<(String, Value)> {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        let mut s = c
            .prepare("SELECT event, details FROM audit ORDER BY seq")
            .unwrap();
        let rows = s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap();
        rows.map(|r| {
            let (e, d) = r.unwrap();
            (e, serde_json::from_str(&d).unwrap())
        })
        .collect()
    }

    pub fn journal_lines(&self, realm_id: &str) -> Vec<Value> {
        std::fs::read_to_string(self.env.journal_path(realm_id))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    pub fn asset_dir(&self, realm_id: &str) -> std::path::PathBuf {
        self.env.lib(&format!("config/assets/{realm_id}"))
    }
}

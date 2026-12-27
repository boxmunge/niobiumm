#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `realm.prune`, `realm.tombstone`, `client.rotate` and `keys.rotate` (contract §6.8-§6.10,
//! §6.15; spec §10).
mod common;
use common::apply::*;
use common::rid;
use nbm_proto::{SignerClient, SignerRequest};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn sha(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

impl Live {
    async fn call(&self, op: &str, a: Value) -> Value {
        self.admin.call(op, a).await
    }

    fn config(&self, realm_id: &str) -> Value {
        let p = self.env.lib(&format!("config/{realm_id}.json"));
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    fn sql(&self, realm_id: &str, sql: &str) {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    fn count(&self, realm_id: &str, sql: &str) -> i64 {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn intent_exists(&self, realm_id: &str) -> bool {
        self.env.lib(&format!("witness/{realm_id}.intent")).exists()
    }

    async fn signer_kids(&self, realm_id: &str) -> Vec<String> {
        let sock = self.env.root.join("run/niobiumm/signer/signer.sock");
        let mut s = SignerClient::connect(&sock, self.env.uid).await.unwrap();
        let r = s
            .call(SignerRequest::KeyList {
                realm_id: rid(realm_id),
            })
            .await
            .unwrap();
        r["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    }

    /// `shop` with an extra, assigned, then disabled role `editor`; returns its realm id.
    async fn shop_with_disabled_editor(&self, assigned: u32) -> String {
        let r = self.create_shop().await;
        let id = r["realm_id"].as_str().unwrap().to_owned();
        let mut spec = shop_spec();
        spec["roles"] = json!(["admin", "member", "editor"]);
        ok(
            "realm.apply",
            &self.apply(args("shop", 1, spec, None)).await,
        );
        for n in 0..assigned {
            self.sql(
                &id,
                &format!(
                    "INSERT INTO users VALUES ('01jf00000000000000000000{n:02}', randomblob(16), 'u', 'active', 0, 1, 1);
                     INSERT INTO user_roles VALUES ('01jf00000000000000000000{n:02}', 'editor');"
                ),
            );
        }
        let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop",
                          "retire_roles": ["editor"]});
        ok(
            "realm.apply",
            &self.apply(args("shop", 2, spec, None)).await,
        );
        id
    }
}

fn last_events(l: &Live, id: &str, n: usize) -> Vec<String> {
    let lines = l.journal_lines(id);
    let mut tail: Vec<String> = lines
        .iter()
        .rev()
        .take(n)
        .map(|x| x["event"].as_str().unwrap().to_owned())
        .collect();
    tail.reverse();
    tail
}

#[tokio::test]
async fn prune_requires_disabled_role() {
    let l = live().await;
    l.create_shop().await;
    let r = l
        .call("realm.prune", json!({"realm": "shop", "roles": ["member"]}))
        .await;
    assert_eq!(
        refused(&r),
        ("conflict".into(), Some("/args/roles/0".into()))
    );
    let r = l
        .call("realm.prune", json!({"realm": "shop", "roles": ["ghost"]}))
        .await;
    assert_eq!(refused(&r).0, "conflict");
}

#[tokio::test]
async fn prune_empty_list_refused() {
    let l = live().await;
    l.create_shop().await;
    let r = l
        .call("realm.prune", json!({"realm": "shop", "roles": []}))
        .await;
    assert_eq!(
        refused(&r),
        ("invalid_value".into(), Some("/args/roles".into()))
    );
}

#[tokio::test]
async fn prune_deletes_assignments_and_journals_purged_then_applied() {
    let l = live().await;
    let id = l.shop_with_disabled_editor(2).await;
    let r = ok(
        "realm.prune",
        &l.call("realm.prune", json!({"realm": "shop"})).await,
    );
    assert_eq!(
        r,
        json!({"purged": [{"name": "editor", "assignments_removed": 2}], "revision": 4})
    );
    assert_eq!(
        l.count(&id, "SELECT COUNT(*) FROM user_roles WHERE role = 'editor'"),
        0
    );
    let cfg = l.config(&id);
    assert_eq!(cfg["realm"]["revision"], 4);
    assert!(cfg["roles"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["name"] != "editor"));
    assert_eq!(last_events(&l, &id, 2), ["role.purged", "realm.applied"]);
    let lines = l.journal_lines(&id);
    assert_eq!(lines[lines.len() - 2]["subject"], json!({"role": "editor"}));
    assert_eq!(l.audit(&id).last().unwrap().0, "role.purged");
    assert!(!l.intent_exists(&id));
    let s = l.status("shop").await;
    assert_eq!(s["state"], "ready");
    assert!(s["roles"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["name"] != "editor"));
    // Nothing left to purge: an empty result and no new revision.
    let r = ok(
        "realm.prune",
        &l.call("realm.prune", json!({"realm": "shop"})).await,
    );
    assert_eq!(r, json!({"purged": [], "revision": 4}));
}

#[tokio::test]
async fn prune_refused_when_clock_behind_journal() {
    let l = live().await;
    let id = l.shop_with_disabled_editor(1).await;
    l.env.refuse_at(&id, now() + 7_200);
    let r = l.call("realm.prune", json!({"realm": "shop"})).await;
    assert_eq!(refused(&r).0, "conflict");
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("The clock reads earlier than the last journal entry"),
        "{r}"
    );
    assert_eq!(
        l.count(&id, "SELECT COUNT(*) FROM user_roles WHERE role = 'editor'"),
        1
    );
}

#[tokio::test]
async fn tombstone_then_slug_reuse_refused() {
    let l = live().await;
    l.create_shop().await;
    let r = l
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "blog"}),
        )
        .await;
    assert_eq!(
        refused(&r),
        ("invalid_value".into(), Some("/args/confirm".into()))
    );
    let r = ok(
        "realm.tombstone",
        &l.call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await,
    );
    assert!(r["realm_id"].as_str().unwrap().starts_with("rlm_"));
    let r = l.apply(args("shop", 0, shop_spec(), Some("shop"))).await;
    assert_eq!(refused(&r).0, "realm_tombstoned");
    let r = l.admin.call("realm.list", json!({})).await;
    assert_eq!(ok("realm.list", &r)["realms"], json!([]));
}

#[tokio::test]
async fn tombstone_deletes_store_config_witness_and_keys_keeps_journal() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let logo = l.put("shop", &png(1)).await;
    let mut spec = shop_spec();
    spec["brand"] = json!({"logo": {"sha256": logo, "alt": "Shop"}});
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    assert!(l.asset_dir(&id).exists());
    assert!(!l.signer_kids(&id).await.is_empty());
    let kids = l.signer_kids(&id).await;
    ok(
        "realm.tombstone",
        &l.call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await,
    );
    assert!(!l.env.store_path(&id).exists());
    assert!(!l.env.lib(&format!("config/{id}.json")).exists());
    assert!(!l.asset_dir(&id).exists());
    for ext in ["head", "gen", "intent"] {
        assert!(!l.env.lib(&format!("witness/{id}.{ext}")).exists(), "{ext}");
    }
    assert!(l.env.journal_path(&id).exists(), "the realm journal stays");
    let sock = l.env.root.join("run/niobiumm/signer/signer.sock");
    let mut s = SignerClient::connect(&sock, l.env.uid).await.unwrap();
    let after = s.call(SignerRequest::KeyList { realm_id: rid(&id) }).await;
    assert!(after.is_err(), "{kids:?} still held: {after:?}");
    let reg: Value =
        serde_json::from_slice(&std::fs::read(l.env.lib("config/registry.json")).unwrap()).unwrap();
    assert!(
        reg["slugs"].get("shop").is_none() && reg["gate_hosts"].get("shop.example.com").is_none()
    );
    let inst = std::fs::read_to_string(l.env.lib("journal/instance.jsonl")).unwrap();
    assert!(inst.lines().last().unwrap().contains("realm.tombstoned"));
}

fn client_of(cfg: &Value) -> Value {
    cfg["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["label"] == "shop")
        .unwrap()
        .clone()
}

fn rotate(realm: &str, previous: bool, families: bool) -> Value {
    json!({"realm": realm, "label": "shop", "revoke_previous": previous, "revoke_families": families})
}

#[tokio::test]
async fn client_rotate_previous_valid_3600s() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let old = r["secret"]["client_secret"].as_str().unwrap().to_owned();
    let before = now();
    let out = ok(
        "client.rotate",
        &l.call("client.rotate", json!({"realm": "shop", "label": "shop"}))
            .await,
    );
    let new = out["client_secret"].as_str().unwrap().to_owned();
    assert!(new.starts_with("nbmcs_") && new != old);
    assert_eq!(out["families_revoked"], 0);
    assert_eq!(out["client_id"], r["secret"]["client_id"]);
    assert!(out["previous_secret_valid_until"].is_string(), "{out}");
    let c = client_of(&l.config(&id));
    assert_eq!(c["secret_hash"], sha(&new));
    assert_eq!(c["prev_secret_hash"], sha(&old));
    let until = c["prev_valid_until"].as_i64().unwrap();
    let rotated = c["secret_rotated_at"].as_i64().unwrap();
    assert_eq!(until, rotated + 3_600);
    assert!(rotated >= before - 1 && rotated <= now() + 1);
    assert_eq!(l.config(&id)["realm"]["revision"], 1, "no revision bump");
    assert_eq!(last_events(&l, &id, 1), ["client.secret_rotated"]);
    assert!(!l.intent_exists(&id));
    for dir in ["config", "journal", "witness", "data/realms"] {
        for e in walk(&l.env.lib(dir)) {
            let bytes = std::fs::read(&e).unwrap();
            let hay = String::from_utf8_lossy(&bytes);
            assert!(!hay.contains(&new), "secret leaked into {}", e.display());
        }
    }
    let aud = l.audit(&id);
    assert_eq!(aud.last().unwrap().0, "client.secret_rotated");
    assert!(!aud.last().unwrap().1.to_string().contains("nbmcs_"));
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[tokio::test]
async fn client_rotate_revoke_previous_removes_prev_hash() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let out = ok(
        "client.rotate",
        &l.call("client.rotate", rotate("shop", true, false)).await,
    );
    assert!(out["previous_secret_valid_until"].is_null());
    let c = client_of(&l.config(&id));
    assert!(c["prev_secret_hash"].is_null() && c["prev_valid_until"].is_null());
    assert_eq!(
        c["secret_hash"],
        sha(out["client_secret"].as_str().unwrap())
    );
    let r = l
        .call("client.rotate", json!({"realm": "shop", "label": "nope"}))
        .await;
    assert_eq!(refused(&r).0, "invalid_value");
}

#[tokio::test]
async fn client_rotate_revoke_families_journals_one_counted_line() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let cid = r["secret"]["client_id"].as_str().unwrap().to_owned();
    // No families yet: nothing to journal.
    let out = ok(
        "client.rotate",
        &l.call("client.rotate", rotate("shop", false, true)).await,
    );
    assert_eq!(out["families_revoked"], 0);
    assert_eq!(last_events(&l, &id, 1), ["client.secret_rotated"]);
    assert_eq!(
        l.journal_lines(&id).last().unwrap()["details"],
        json!({"families_revoked": 0})
    );
    l.sql(
        &id,
        &format!(
            "INSERT INTO users VALUES ('01jf0000000000000000000005', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
             INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at)
             VALUES ('f1', '01jf0000000000000000000006', '{cid}', '01jf0000000000000000000005', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999),
                    ('f2', '01jf0000000000000000000007', '{cid}', '01jf0000000000000000000005', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999),
                    ('f3', '01jf0000000000000000000008', 'cl_01jf0000000000000000000099', '01jf0000000000000000000005', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999);
             INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at, revoked_at, revoke_reason)
             VALUES ('f4', '01jf0000000000000000000009', '{cid}', '01jf0000000000000000000005', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999, 5, 'logout');"
        ),
    );
    let out = ok(
        "client.rotate",
        &l.call("client.rotate", rotate("shop", false, true)).await,
    );
    assert_eq!(out["families_revoked"], 2);
    // One line stands for every family revoked, with their count.
    assert_eq!(
        last_events(&l, &id, 2),
        ["client.secret_rotated", "client.secret_rotated"]
    );
    let lines = l.journal_lines(&id);
    let last = lines.last().unwrap();
    assert_eq!(last["details"], json!({"families_revoked": 2}));
    assert_eq!(last["subject"], json!({"client_id": cid}));
    assert_eq!(last["origin"], "admin");
    // Exactly the client's live families were revoked by the rotation: f3 (other client) and
    // f4 (already revoked, reason kept) are untouched.
    let n = |w: &str| l.count(&id, &format!("SELECT COUNT(*) FROM families WHERE {w}"));
    assert_eq!(n("revoke_reason = 'secret_rotated'"), 2);
    assert_eq!(n("revoked_at IS NULL"), 1);
    assert_eq!(n("revoke_reason = 'logout'"), 1);
}

fn key_states(cfg: &Value) -> Vec<(String, String)> {
    cfg["keys"]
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

fn kid_in(cfg: &Value, state: &str) -> String {
    key_states(cfg)
        .into_iter()
        .find(|(_, s)| s == state)
        .unwrap()
        .0
}

#[tokio::test]
async fn keys_rotate_new_active_and_next_previous_retiring() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let before = l.config(&id);
    let (old_active, old_next) = (kid_in(&before, "active"), kid_in(&before, "next"));
    let out = ok(
        "keys.rotate",
        &l.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    let after = l.config(&id);
    assert_eq!(out["retiring_kid"], old_active);
    assert_eq!(out["active_kid"], kid_in(&after, "active"));
    assert_eq!(out["next_kid"], kid_in(&after, "next"));
    assert!(![&old_active, &old_next].contains(&&kid_in(&after, "active")));
    let state = |kid: &str| {
        key_states(&after)
            .into_iter()
            .find(|(k, _)| k == kid)
            .unwrap()
            .1
    };
    assert_eq!(state(&old_active), "retiring");
    assert_eq!(state(&old_next), "retired");
    let keys = after["keys"].as_array().unwrap();
    let get = |kid: &str| keys.iter().find(|k| k["kid"] == kid).unwrap().clone();
    assert!(get(out["active_kid"].as_str().unwrap())["activated_at"].is_i64());
    assert!(get(&old_active)["retiring_at"].is_i64());
    assert!(get(&old_next)["retired_at"].is_i64());
    // The signer signs with the new key and still holds the retiring one.
    let held = l.signer_kids(&id).await;
    assert!(held.contains(&old_active) && !held.contains(&old_next));
    assert!(held.contains(&out["active_kid"].as_str().unwrap().to_owned()));
    assert_eq!(last_events(&l, &id, 1), ["keys.rotated"]);
    assert_eq!(
        l.journal_lines(&id).last().unwrap()["subject"],
        json!({"active_kid": out["active_kid"]})
    );
    assert_eq!(l.audit(&id).last().unwrap().0, "keys.rotated");
    assert!(!l.intent_exists(&id));
    // A rotated realm is still ready: active (with activated_at) and next both exist.
    assert_eq!(l.status("shop").await["state"], "ready");
    assert_eq!(
        l.status("shop").await["keys"]["active_kid"],
        out["active_kid"]
    );
}

#[tokio::test]
async fn keys_rotate_retire_previous_now_deletes_private_key() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let old_active = kid_in(&l.config(&id), "active");
    let out = ok(
        "keys.rotate",
        &l.call(
            "keys.rotate",
            json!({"realm": "shop", "retire_previous_now": true}),
        )
        .await,
    );
    assert!(out["retiring_kid"].is_null());
    let after = l.config(&id);
    assert!(key_states(&after).contains(&(old_active.clone(), "retired".into())));
    assert!(!l.signer_kids(&id).await.contains(&old_active));
    assert_eq!(l.status("shop").await["state"], "ready");
}

#[tokio::test]
async fn previous_next_key_deleted_on_rotate() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let old_next = kid_in(&l.config(&id), "next");
    ok(
        "keys.rotate",
        &l.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    assert!(!l.signer_kids(&id).await.contains(&old_next));
    // Twice in a row keeps the invariant: one active, one next.
    ok(
        "keys.rotate",
        &l.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    let states = key_states(&l.config(&id));
    for want in ["active", "next"] {
        assert_eq!(states.iter().filter(|(_, s)| s == want).count(), 1);
    }
    assert_eq!(l.status("shop").await["state"], "ready");
}

#[tokio::test]
async fn keys_rotate_retire_previous_now_also_retires_a_retiring_key() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let first = ok(
        "keys.rotate",
        &l.call("keys.rotate", json!({"realm": "shop"})).await,
    );
    let retiring = first["retiring_kid"].as_str().unwrap().to_owned();
    let out = ok(
        "keys.rotate",
        &l.call(
            "keys.rotate",
            json!({"realm": "shop", "retire_previous_now": true}),
        )
        .await,
    );
    assert!(out["retiring_kid"].is_null());
    let states = key_states(&l.config(&id));
    assert!(states.contains(&(retiring.clone(), "retired".into())));
    assert!(!states.iter().any(|(_, s)| s == "retiring"));
    let held = l.signer_kids(&id).await;
    assert!(!held.contains(&retiring));
    assert_eq!(held.len(), 2);
    assert_eq!(l.status("shop").await["state"], "ready");
}

/// A role is created at the apply's time, so an apply that creates one is refused while the
/// clock reads earlier than the journal's last entry; one that creates none goes ahead.
#[tokio::test]
async fn apply_creating_a_role_refused_when_clock_behind_journal() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    l.env.refuse_at(&id, now() + 7_200);
    let mut spec = shop_spec();
    spec["roles"] = json!(["admin", "member", "editor"]);
    let r = l.apply(args("shop", 1, spec, None)).await;
    assert_eq!(
        refused(&r),
        ("conflict".into(), Some("/args/spec/roles".into())),
        "{r}"
    );
    let mut spec = shop_spec();
    spec["display_name"] = json!("Shop 2");
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
}

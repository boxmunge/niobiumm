#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `realm.apply`: creation, validation, revision, diff, journaling and concurrency
//! (contract §6.5, spec §10).
mod common;
use common::apply::*;
use common::req;
use serde_json::{json, Value};
use std::time::Duration;

fn names(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| {
            x.as_str()
                .map_or_else(|| x["name"].as_str().unwrap().to_owned(), str::to_owned)
        })
        .collect()
}

#[tokio::test]
async fn create_returns_issuer_and_secret_once() {
    let l = live().await;
    let r = l.create_shop().await;
    assert_eq!(r["created"], true);
    assert_eq!(r["revision"], 1);
    assert_eq!(r["issuer"], "https://auth.example.com/r/shop");
    let secret = r["secret"]["client_secret"].as_str().unwrap().to_owned();
    assert!(
        secret.starts_with("nbmcs_") && secret.len() == 49,
        "{secret}"
    );
    assert_eq!(r["secret"]["label"], "shop");
    assert_eq!(names(&r["diff"]["roles_created"]), ["admin", "member"]);
    let s = l.status("shop").await;
    assert_eq!(s["state"], "ready");
    assert_eq!(s["revision"], 1);
    let clients = s["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 1, "the gate client is not listed: {s}");
    assert_eq!(clients[0]["has_secret"], true);
    assert_eq!(clients[0]["client_id"], r["secret"]["client_id"]);
    let realm_id = r["realm_id"].as_str().unwrap();
    // The secret appears nowhere but the reply.
    for dir in ["config", "journal", "witness", "data/realms"] {
        for e in walk(&l.env.lib(dir)) {
            let bytes = std::fs::read(&e).unwrap();
            let hay = String::from_utf8_lossy(&bytes);
            assert!(!hay.contains(&secret), "secret leaked into {}", e.display());
        }
    }
    assert!(!s.to_string().contains("nbmcs_"));
    // The registry knows the realm and its gate host.
    let reg: Value =
        serde_json::from_slice(&std::fs::read(l.env.lib("config/registry.json")).unwrap()).unwrap();
    assert_eq!(reg["slugs"]["shop"]["realm_id"], realm_id);
    assert_eq!(reg["gate_hosts"]["shop.example.com"], realm_id);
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
async fn create_new_client_without_mint_for_refused() {
    let l = live().await;
    let (code, field) = refused(&l.apply(args("shop", 0, shop_spec(), None)).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("missing_field", Some("/args/mint_for"))
    );
    // Nothing was created.
    let r = l.admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_eq!(refused(&r).0, "realm_not_found");
    assert!(!l.env.lib("config/registry.json").exists());
}

#[tokio::test]
async fn mint_for_gate_only_client_refused() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["clients"]
        .as_array_mut()
        .unwrap()
        .push(client("gated", &[], &[], json!([])));
    let (code, field) = refused(&l.apply(args("shop", 1, spec, Some("gated"))).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/mint_for"))
    );
}

#[tokio::test]
async fn revision_conflict_reports_current() {
    let l = live().await;
    l.create_shop().await;
    let r = l.apply(args("shop", 7, shop_spec(), None)).await;
    assert_eq!(refused(&r).0, "revision_conflict");
    assert!(r["error"]["message"].as_str().unwrap().contains('1'), "{r}");
    let r = l.apply(args("shop", 0, shop_spec(), Some("shop"))).await;
    assert_eq!(refused(&r).0, "revision_conflict");
    let r = l.apply(args("nope", 3, shop_spec(), None)).await;
    assert_eq!(refused(&r).0, "realm_not_found");
}

#[tokio::test]
async fn auth_host_change_refused() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["auth_host"] = json!("login.example.com");
    let r = l.apply(args("shop", 1, spec, None)).await;
    let (code, field) = refused(&r);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/auth_host"))
    );
    let msg = r["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("auth.example.com") && msg.contains("passkey"),
        "{msg}"
    );
}

#[tokio::test]
async fn roles_additive_and_retire_rules() {
    let l = live().await;
    l.create_shop().await;
    // Additive: `member` stays although it isn't listed; `editor` is created.
    let mut spec = shop_spec();
    spec["roles"] = json!(["admin", "editor"]);
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 1, spec.clone(), None)).await,
    );
    assert_eq!(names(&r["diff"]["roles_created"]), ["editor"]);
    assert_eq!(names(&r["diff"]["roles_existing"]), ["admin"]);
    assert_eq!(r["revision"], 2);
    // Retire `editor`.
    spec["roles"] = json!([]);
    spec["retire_roles"] = json!(["editor"]);
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, spec.clone(), None)).await,
    );
    assert_eq!(
        r["diff"]["roles_retired"],
        json!([{"name": "editor", "assigned_users": 0}])
    );
    let s = l.status("shop").await;
    let editor = s["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["name"] == "editor")
        .unwrap()
        .clone();
    assert_eq!(editor["state"], "disabled");
    assert!(editor["disabled_at"].is_string());
    // A role both listed and retired is refused.
    spec["roles"] = json!(["editor"]);
    let (code, field) = refused(&l.apply(args("shop", 3, spec.clone(), None)).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/retire_roles/0"))
    );
    // Listing it again re-enables it.
    spec["retire_roles"] = json!([]);
    let r = ok("realm.apply", &l.apply(args("shop", 3, spec, None)).await);
    assert_eq!(
        r["diff"]["roles_reenabled"],
        json!([{"name": "editor", "assigned_users": 0}])
    );
    // A client may only name active roles.
    let mut spec = shop_spec();
    spec["clients"][0]["allowed_roles"] = json!(["admin", "ghost"]);
    let (code, field) = refused(&l.apply(args("shop", 4, spec, None)).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        (
            "invalid_value",
            Some("/args/spec/clients/0/allowed_roles/1")
        )
    );
}

#[tokio::test]
async fn retire_role_still_allowed_by_client_refused_naming_client() {
    let l = live().await;
    l.create_shop().await;
    let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop",
                      "retire_roles": ["member"]});
    let r = l.apply(args("shop", 1, spec, None)).await;
    let (code, field) = refused(&r);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/retire_roles/0"))
    );
    assert!(
        r["error"]["message"].as_str().unwrap().contains("shop"),
        "{r}"
    );
}

#[tokio::test]
async fn route_roles_not_subset_refused_with_pointer() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["clients"][0]["allowed_roles"] = json!(["member"]);
    let (code, field) = refused(&l.apply(args("shop", 1, spec, None)).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        (
            "invalid_value",
            Some("/args/spec/clients/0/gate_routes/0/roles/0")
        )
    );
}

#[tokio::test]
async fn gate_host_in_other_realm_refused_naming_realm() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["display_name"] = json!("Blog");
    spec["clients"][0]["label"] = json!("blog");
    let r = l.apply(args("blog", 0, spec, Some("blog"))).await;
    let (code, field) = refused(&r);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/clients/0/gate_routes/0/host"))
    );
    assert!(
        r["error"]["message"].as_str().unwrap().contains("shop"),
        "{r}"
    );
}

fn many_clients(n: usize) -> Value {
    (0..n)
        .map(|i| client(&format!("c{i}"), &[], &[], json!([])))
        .collect()
}

#[tokio::test]
async fn caps_enforced() {
    let l = live().await;
    l.create_shop().await;
    let base = || json!({"auth_host": "auth.example.com", "display_name": "Shop"});
    let cap = |r: &Value| refused(r).0;
    let mut s = base();
    s["clients"] = many_clients(33);
    assert_eq!(
        cap(&l.apply(args("shop", 1, s, None)).await),
        "cap_exceeded"
    );
    // 32 listed plus the existing `shop` client is 33 in the realm.
    let mut s = base();
    s["clients"] = many_clients(32);
    let r = l.apply(args("shop", 1, s, None)).await;
    assert_eq!(cap(&r), "cap_exceeded");
    assert!(
        r["error"]["message"].as_str().unwrap().contains("33"),
        "{r}"
    );
    let routes: Vec<Value> = (0..257)
        .map(|i| json!({"host": "shop.example.com", "route_id": format!("r{i}"), "roles": []}))
        .collect();
    let mut s = base();
    s["clients"] = json!([client("g", &[], &[], json!(routes))]);
    assert_eq!(
        cap(&l.apply(args("shop", 1, s, None)).await),
        "cap_exceeded"
    );
    // 256 more routes on a new client plus the existing one is 257 in the realm.
    let mut s = base();
    s["clients"] = json!([client("g", &[], &[], json!(routes[..256]))]);
    assert_eq!(
        cap(&l.apply(args("shop", 1, s, None)).await),
        "cap_exceeded"
    );
    let mut s = base();
    s["roles"] = json!((0..65).map(|i| format!("r{i}")).collect::<Vec<_>>());
    assert_eq!(
        cap(&l.apply(args("shop", 1, s, None)).await),
        "cap_exceeded"
    );
    // 63 new roles plus the 2 existing ones is 65.
    let mut s = base();
    s["roles"] = json!((0..63).map(|i| format!("r{i}")).collect::<Vec<_>>());
    assert_eq!(
        cap(&l.apply(args("shop", 1, s, None)).await),
        "cap_exceeded"
    );
    // Serialised args of 262,145 bytes.
    let mut a = args("shop", 1, base(), None);
    let pad = 262_145 - serde_json::to_vec(&a).unwrap().len() + "Shop".len();
    a["spec"]["display_name"] = json!("x".repeat(pad));
    assert_eq!(serde_json::to_vec(&a).unwrap().len(), 262_145);
    let (code, field) = refused(&l.apply(a).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("cap_exceeded", Some("/args"))
    );
    assert_eq!(l.status("shop").await["revision"], 1);
}

#[tokio::test]
async fn noop_apply_returns_empty_diff_same_revision() {
    let l = live().await;
    l.create_shop().await;
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 1, shop_spec(), None)).await,
    );
    assert_eq!(
        (r["created"].clone(), r["revision"].clone()),
        (json!(false), json!(1))
    );
    assert_eq!(r["secret"], Value::Null);
    let d = &r["diff"];
    assert_eq!(d["realm"], json!({}));
    for k in [
        "roles_created",
        "roles_reenabled",
        "roles_retired",
        "clients_created",
        "clients_updated",
        "clients_removed",
    ] {
        assert_eq!(d[k], json!([]), "{k}");
    }
    assert_eq!(names(&d["roles_existing"]), ["admin", "member"]);
    let realm_id = r["realm_id"].as_str().unwrap();
    // No journal line for a change that didn't happen.
    assert_eq!(l.journal_lines(realm_id).len(), 3); // created, applied, secret_rotated
}

#[tokio::test]
async fn diff_categories_always_present() {
    let l = live().await;
    let r = l.create_shop().await;
    let mut spec = shop_spec();
    spec["display_name"] = json!("Shop & Co");
    spec["session"] = json!({"idle_seconds": 604_800, "absolute_seconds": 2_592_000});
    spec["clients"][0]["redirect_uris"] = json!(["https://shop.example.com/cb2"]);
    spec["clients"].as_array_mut().unwrap().push(client(
        "blog",
        &["https://blog.example.com/cb"],
        &[],
        json!([]),
    ));
    let r2 = ok(
        "realm.apply",
        &l.apply(args("shop", 1, spec, Some("blog"))).await,
    );
    let d = &r2["diff"];
    assert_eq!(
        d["realm"]["display_name"],
        json!({"from": "Shop", "to": "Shop & Co"})
    );
    assert_eq!(d["realm"]["session"]["to"]["idle_seconds"], 604_800);
    assert_eq!(d["clients_created"][0]["label"], "blog");
    assert_eq!(
        d["clients_updated"],
        json!([{"label": "shop", "client_id": r["secret"]["client_id"], "fields": ["redirect_uris"]}])
    );
    assert_eq!(r2["revision"], 2);
    // A mint on its own doesn't bump the revision, but rotates (previous valid for an hour).
    let r3 = ok(
        "realm.apply",
        &l.apply(args(
            "shop",
            2,
            json!({"auth_host": "auth.example.com",
        "display_name": "Shop & Co"}),
            Some("shop"),
        ))
        .await,
    );
    assert_eq!(r3["revision"], 2);
    let s = l.status("shop").await;
    let shop = s["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["label"] == "shop")
        .unwrap()
        .clone();
    assert!(shop["previous_secret_valid_until"].is_string(), "{shop}");
    let lines = l.journal_lines(r["realm_id"].as_str().unwrap());
    assert_eq!(lines.last().unwrap()["event"], "client.secret_rotated");
}

#[tokio::test]
async fn remove_clients_revokes_and_removes_routes() {
    let l = live().await;
    let r = l.create_shop().await;
    let realm_id = r["realm_id"].as_str().unwrap().to_owned();
    let cid = r["secret"]["client_id"].as_str().unwrap().to_owned();
    // A family for the client, as front would have made it.
    let c = rusqlite::Connection::open(l.env.store_path(&realm_id)).unwrap();
    c.execute_batch(&format!(
        "INSERT INTO users VALUES ('01jf0000000000000000000005', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
         INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at)
         VALUES ('f1', '01jf0000000000000000000006', '{cid}', '01jf0000000000000000000005', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999),
                ('f2', '01jf0000000000000000000007', '{cid}', '01jf0000000000000000000005', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999);"
    ))
    .unwrap();
    drop(c);
    // Listing the removed client's label too is refused.
    let mut spec = shop_spec();
    spec["remove_clients"] = json!([cid]);
    let (code, field) = refused(&l.apply(args("shop", 1, spec, None)).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/remove_clients/0"))
    );
    let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop",
                      "remove_clients": ["cl_01jf0000000000000000000009"]});
    assert_eq!(
        refused(&l.apply(args("shop", 1, spec, None)).await).0,
        "conflict"
    );
    let spec =
        json!({"auth_host": "auth.example.com", "display_name": "Shop", "remove_clients": [cid]});
    let r = ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    assert_eq!(
        r["diff"]["clients_removed"],
        json!([{"label": "shop", "client_id": cid}])
    );
    let s = l.status("shop").await;
    assert_eq!(s["clients"], json!([]));
    let c = rusqlite::Connection::open(l.env.store_path(&realm_id)).unwrap();
    let mut q = c
        .prepare("SELECT public_gid FROM families WHERE revoked_at IS NOT NULL AND revoke_reason = 'client_removed' ORDER BY public_gid")
        .unwrap();
    let revoked: Vec<String> = q
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(
        revoked,
        ["01jf0000000000000000000006", "01jf0000000000000000000007"]
    );
    // The apply's own `realm.applied` stands for the removed client's families: no line
    // per family.
    let lines = l.journal_lines(&realm_id);
    assert!(lines.iter().all(|x| x["event"] != "family.revoked"));
    let applied = lines.last().unwrap();
    assert_eq!(applied["event"], "realm.applied");
    assert_eq!(applied["details"], json!({"clients_removed": [cid]}));
    let reg: Value =
        serde_json::from_slice(&std::fs::read(l.env.lib("config/registry.json")).unwrap()).unwrap();
    assert_eq!(reg["gate_hosts"], json!({}));
}

#[tokio::test]
async fn realm_applied_carries_full_config_without_secrets() {
    let l = live().await;
    let r = l.create_shop().await;
    let realm_id = r["realm_id"].as_str().unwrap();
    let text = std::fs::read_to_string(l.env.journal_path(realm_id)).unwrap();
    assert!(!text.contains("secret_hash") && !text.contains("nbmcs_"));
    assert!(!text.contains("public_jwk"));
    let lines = l.journal_lines(realm_id);
    let events: Vec<_> = lines.iter().map(|x| x["event"].as_str().unwrap()).collect();
    assert_eq!(
        events,
        ["realm.created", "realm.applied", "client.secret_rotated"]
    );
    let cfg = &lines[1]["subject"]["config"];
    assert_eq!(lines[1]["subject"]["revision"], 1);
    let clients = cfg["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 2);
    let gate = clients.iter().find(|c| c["kind"] == "gate").unwrap();
    assert_eq!(gate["label"], Value::Null);
    assert_eq!(
        gate["redirect_uris"],
        json!(["https://shop.example.com/__boxmunge/gate/callback"])
    );
    assert_eq!(cfg["gate_routes"][0]["route_id"], "web-admin");
    assert_eq!(cfg["realm"]["display_name"], "Shop");
    assert_eq!(cfg["roles"].as_array().unwrap().len(), 2);
    // The instance journal holds the commit point.
    let inst = std::fs::read_to_string(l.env.lib("journal/instance.jsonl")).unwrap();
    assert!(inst.contains(realm_id) && inst.contains("realm.created"));
}

#[tokio::test]
async fn two_connections_apply_concurrently_one_conflicts() {
    let l = live().await;
    l.create_shop().await;
    let mut a = shop_spec();
    a["display_name"] = json!("A");
    let mut b = shop_spec();
    b["display_name"] = json!("B");
    let (mut ca, mut cb) = (l.admin.connect().await, l.admin.connect().await);
    ca.send(&req("realm.apply", args("shop", 1, a, None))).await;
    cb.send(&req("realm.apply", args("shop", 1, b, None))).await;
    let (ra, rb) = tokio::join!(ca.recv(), cb.recv());
    let oks = [&ra, &rb].iter().filter(|r| r["ok"] == true).count();
    assert_eq!(oks, 1, "{ra} {rb}");
    let loser = if ra["ok"] == true { &rb } else { &ra };
    assert_eq!(refused(loser).0, "revision_conflict");
    assert_eq!(l.status("shop").await["revision"], 2);
}

#[tokio::test]
async fn disconnect_mid_reply_op_still_applied() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["display_name"] = json!("Gone");
    {
        let mut c = l.admin.connect().await;
        c.send(&req("realm.apply", args("shop", 1, spec, None)))
            .await;
    }
    for _ in 0..50 {
        if l.status("shop").await["display_name"] == "Gone" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the apply did not happen after the client went away");
}

#[tokio::test]
async fn two_realms_one_auth_host_isolated() {
    let l = live().await;
    let shop = l.create_shop().await;
    let mut spec = shop_spec();
    spec["display_name"] = json!("Blog");
    spec["clients"][0]["gate_routes"][0]["host"] = json!("blog.example.com");
    let blog = ok(
        "realm.apply",
        &l.apply(args("blog", 0, spec, Some("shop"))).await,
    );
    assert_eq!(blog["issuer"], "https://auth.example.com/r/blog");
    assert_ne!(blog["secret"]["client_id"], shop["secret"]["client_id"]);
    let (s, b) = (l.status("shop").await, l.status("blog").await);
    assert_eq!(
        (s["display_name"].clone(), b["display_name"].clone()),
        (json!("Shop"), json!("Blog"))
    );
    assert_eq!(
        s["clients"][0]["gate_routes"][0]["host"],
        "shop.example.com"
    );
    assert_eq!(
        b["clients"][0]["gate_routes"][0]["host"],
        "blog.example.com"
    );
    for (r, other) in [(&shop, &blog), (&blog, &shop)] {
        let id = r["realm_id"].as_str().unwrap();
        let other_id = other["realm_id"].as_str().unwrap();
        for line in l.journal_lines(id) {
            assert_eq!(line["realm_id"], id);
        }
        let cfg = std::fs::read_to_string(l.env.lib(&format!("config/{id}.json"))).unwrap();
        assert!(!cfg.contains(other_id));
    }
    let list = ok("realm.list", &l.admin.call("realm.list", json!({})).await);
    assert_eq!(list["realms"][0]["clients"], 1);
}

/// The store is built away from the shared directory's other files and moved into place
/// complete: one file, mode 0660, nothing but admin's placeholder left beside it.
#[tokio::test]
async fn creation_moves_a_complete_store_into_place() {
    use std::os::unix::fs::PermissionsExt;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut names: Vec<String> = std::fs::read_dir(l.env.lib("data/realms"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm"))
        .collect();
    names.sort();
    // Beside the store: admin's empty placeholder at its journal name.
    assert_eq!(
        names,
        vec![format!("{id}.sqlite"), format!("{id}.sqlite-journal")]
    );
    let m = std::fs::metadata(l.env.store_path(&id)).unwrap();
    assert_eq!(m.permissions().mode() & 0o7777, 0o660);
}

#[tokio::test]
async fn failed_creation_names_the_step_and_leaves_nothing() {
    let l = live().await;
    let stores = l.env.lib("data/realms");
    std::fs::remove_dir(&stores).unwrap();
    let r = l.apply(args("shop", 0, shop_spec(), Some("shop"))).await;
    let (code, _) = refused(&r);
    assert_eq!(code, "internal");
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("create.store"),
        "{r}"
    );
    for dir in ["config", "witness"] {
        let left: Vec<_> = std::fs::read_dir(l.env.lib(dir)).unwrap().collect();
        assert!(left.is_empty(), "{dir} still holds {left:?}");
    }
    assert!(
        !l.env.lib("journal/instance.jsonl").exists()
            || !std::fs::read_to_string(l.env.lib("journal/instance.jsonl"))
                .unwrap()
                .contains("shop")
    );
    // Nothing was committed, so the same slug can be created once the directory is back.
    std::fs::create_dir(&stores).unwrap();
    assert_eq!(l.create_shop().await["revision"], 1);
}

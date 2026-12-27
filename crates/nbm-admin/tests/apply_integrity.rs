#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `realm.apply` integrity rules: the audit record commits with the change, order-insensitive
//! lists, unknowable gate hosts, invalidated secrets, and validation before the revision.
mod common;
use common::apply::*;
use serde_json::{json, Value};

#[tokio::test]
async fn audit_record_commits_with_the_change() {
    let l = live().await;
    let r = l.create_shop().await;
    let realm_id = r["realm_id"].as_str().unwrap().to_owned();
    let mut spec = shop_spec();
    spec["display_name"] = json!("Shop 2");
    ok(
        "realm.apply",
        &l.apply(args("shop", 1, spec.clone(), None)).await,
    );
    // Every journaled revision has its audit record.
    let revs: Vec<_> = l
        .audit(&realm_id)
        .iter()
        .filter(|(e, _)| e == "realm.applied")
        .map(|(_, d)| d["revision"].clone())
        .collect();
    assert_eq!(revs, [json!(1), json!(2)]);
    // A last audit row that can't be chained on makes the whole apply refuse: the record is
    // in the commit's transaction, so nothing else moved either.
    let c = rusqlite::Connection::open(l.env.store_path(&realm_id)).unwrap();
    c.execute(
        &format!(
            "UPDATE audit SET seq = {} WHERE seq = (SELECT MAX(seq) FROM audit)",
            i64::MAX
        ),
        [],
    )
    .unwrap();
    drop(c);
    let lines_before = l.journal_lines(&realm_id).len();
    spec["display_name"] = json!("Shop 3");
    let r = l.apply(args("shop", 2, spec, None)).await;
    assert_eq!(refused(&r).0, "realm_not_ready", "{r}");
    assert_eq!(l.journal_lines(&realm_id).len(), lines_before);
    let s = l.status("shop").await;
    assert_eq!(
        (s["display_name"].clone(), s["revision"].clone()),
        (json!("Shop 2"), json!(2))
    );
    assert!(!l.env.lib(&format!("witness/{realm_id}.intent")).exists());
}

#[tokio::test]
async fn reordered_lists_are_not_a_change() {
    let l = live().await;
    let mut spec = shop_spec();
    spec["clients"][0]["redirect_uris"] =
        json!(["https://shop.example.com/b", "https://shop.example.com/a"]);
    spec["clients"][0]["post_logout_redirect_uris"] =
        json!(["https://shop.example.com/y", "https://shop.example.com/x"]);
    ok(
        "realm.apply",
        &l.apply(args("shop", 0, spec.clone(), Some("shop"))).await,
    );
    let s = l.status("shop").await;
    assert_eq!(
        s["clients"][0]["redirect_uris"],
        json!(["https://shop.example.com/a", "https://shop.example.com/b"])
    );
    let c = &mut spec["clients"][0];
    c["redirect_uris"] = json!(["https://shop.example.com/a", "https://shop.example.com/b"]);
    c["post_logout_redirect_uris"] =
        json!(["https://shop.example.com/x", "https://shop.example.com/y"]);
    c["allowed_roles"] = json!(["member", "admin"]);
    let r = ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    assert_eq!(r["revision"], 1);
    assert_eq!(r["diff"]["clients_updated"], json!([]));
}

#[tokio::test]
async fn unknowable_gate_hosts_of_another_realm_refuse_new_routes() {
    let l = live().await;
    let shop = l.create_shop().await;
    let mut spec = shop_spec();
    spec["display_name"] = json!("Blog");
    spec["clients"][0]["gate_routes"][0]["host"] = json!("blog.example.com");
    ok(
        "realm.apply",
        &l.apply(args("blog", 0, spec.clone(), Some("shop"))).await,
    );
    let shop_id = shop["realm_id"].as_str().unwrap();
    std::fs::write(l.env.lib(&format!("config/{shop_id}.json")), b"{").unwrap();
    std::fs::write(l.env.journal_path(shop_id), b"not a journal\n").unwrap();
    let r = l.apply(args("blog", 1, spec, None)).await;
    let (code, field) = refused(&r);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/clients"))
    );
    assert!(
        r["error"]["message"].as_str().unwrap().contains("shop"),
        "{r}"
    );
    // An apply that lists no gate routes can't claim a host, so it goes ahead.
    let r = l
        .apply(args(
            "blog",
            1,
            json!({"auth_host": "auth.example.com", "display_name": "Blog 2"}),
            None,
        ))
        .await;
    assert_eq!(ok("realm.apply", &r)["revision"], 2);
}

#[tokio::test]
async fn mint_never_keeps_an_invalidated_secret_as_previous() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap();
    let path = l.env.lib(&format!("config/{id}.json"));
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for c in cfg["clients"].as_array_mut().unwrap() {
        if c["kind"] == "app" {
            c["secrets_invalidated"] = json!(true);
        }
    }
    std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop"});
    ok(
        "realm.apply",
        &l.apply(args("shop", 1, spec, Some("shop"))).await,
    );
    let cfg: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let app = cfg["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "app")
        .unwrap()
        .clone();
    assert_eq!(app["prev_secret_hash"], Value::Null);
    assert_eq!(app["prev_valid_until"], Value::Null);
    assert_eq!(app["secrets_invalidated"], false);
}

#[tokio::test]
async fn validation_comes_before_the_revision_check() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["auth_host"] = json!("login.example.com");
    let (code, field) = refused(&l.apply(args("shop", 9, spec, None)).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/auth_host"))
    );
}

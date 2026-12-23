#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Which hosts a realm may claim: a gate host belongs to one realm and is never an auth host,
//! including a host an unfinished operation of another realm is about to take.
mod common;
use common::apply::*;
use common::crash::{arm, disarm, restart, SERIAL};
use common::Env;
use nbm_journal::IntentRecord;
use nbm_store::Head;
use serde_json::{json, Value};

fn blog_spec(auth_host: &str, route_host: &str) -> Value {
    json!({
        "auth_host": auth_host,
        "display_name": "Blog",
        "clients": [client("blog", &[], &[], json!([{"host": route_host, "route_id": "web", "roles": []}]))]
    })
}

async fn with_shop_and_blog() -> (Live, String, String) {
    let l = live().await;
    let shop = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = l
        .apply(args(
            "blog",
            0,
            blog_spec("blog-auth.example.com", "blog.example.com"),
            None,
        ))
        .await;
    let blog = ok("realm.apply", &r)["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    (l, shop, blog)
}

fn conflict_at(r: &Value, field: &str) {
    let (code, got) = refused(r);
    assert_eq!(
        (code.as_str(), got.as_deref()),
        ("conflict", Some(field)),
        "{r}"
    );
}

#[tokio::test]
async fn gate_route_on_the_realms_own_auth_host_is_refused() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["clients"][0]["gate_routes"][0]["host"] = json!("auth.example.com");
    let r = l.apply(args("shop", 1, spec, None)).await;
    conflict_at(&r, "/args/spec/clients/0/gate_routes/0/host");
}

#[tokio::test]
async fn gate_route_on_another_realms_auth_host_is_refused() {
    let (l, ..) = with_shop_and_blog().await;
    let mut spec = shop_spec();
    spec["clients"][0]["gate_routes"][0]["host"] = json!("blog-auth.example.com");
    let r = l.apply(args("shop", 1, spec, None)).await;
    conflict_at(&r, "/args/spec/clients/0/gate_routes/0/host");
    assert!(
        r["error"]["message"].as_str().unwrap().contains("blog"),
        "{r}"
    );
}

#[tokio::test]
async fn new_realm_auth_host_that_is_a_gate_host_is_refused() {
    let l = live().await;
    l.create_shop().await;
    let r = l
        .apply(args(
            "blog",
            0,
            blog_spec("shop.example.com", "blog.example.com"),
            None,
        ))
        .await;
    conflict_at(&r, "/args/spec/auth_host");
}

#[tokio::test]
async fn host_of_another_realms_open_operation_is_refused() {
    let (l, shop, _) = with_shop_and_blog().await;
    // An operation of a third realm, recorded but unfinished, that will claim `held.example.com`.
    let mut target: Value =
        serde_json::from_slice(&std::fs::read(l.env.lib(&format!("config/{shop}.json"))).unwrap())
            .unwrap();
    let third = "rlm_01jf0000000000000000000009";
    target["realm"]["realm_id"] = json!(third);
    target["realm"]["slug"] = json!("third");
    target["gate_routes"][0]["host"] = json!("held.example.com");
    let rec = IntentRecord {
        op: "realm.apply".into(),
        args_redacted: json!({}),
        target_config: Some(target),
        head_before: Head {
            seq: 0,
            hash: [0; 32],
        },
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: "intent".into(),
        kids: Vec::new(),
        rows: None,
    };
    nbm_journal::write_intent(&l.env.lib("witness"), &common::rid(third), &rec).unwrap();
    let mut spec = blog_spec("blog-auth.example.com", "held.example.com");
    let r = l.apply(args("blog", 1, spec.clone(), None)).await;
    conflict_at(&r, "/args/spec/clients/0/gate_routes/0/host");
    assert!(
        r["error"]["message"].as_str().unwrap().contains("third"),
        "{r}"
    );
    spec["clients"][0]["gate_routes"][0]["host"] = json!("free.example.com");
    ok("realm.apply", &l.apply(args("blog", 1, spec, None)).await);
}

#[tokio::test]
async fn recovery_does_not_write_a_target_another_realm_claims() {
    let _g = SERIAL.lock().await;
    let (l, shop, blog) = with_shop_and_blog().await;
    let mut spec = shop_spec();
    spec["clients"][0]["gate_routes"] = json!([
        {"host": "shop.example.com", "route_id": "web-admin", "roles": ["admin"]},
        {"host": "extra.example.com", "route_id": "extra", "roles": []}
    ]);
    let copy = Env::new();
    let fired = arm("commit.intent_written", &l.env, &copy);
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    disarm();
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    // Another realm's file claims the host the recorded target adds.
    let path = copy.lib(&format!("config/{blog}.json"));
    let mut cfg: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    cfg["gate_routes"][0]["host"] = json!("extra.example.com");
    std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let r = restart(copy).await;
    assert_eq!(
        r.admin.recovery,
        vec![(
            shop.clone(),
            "realm.apply".to_owned(),
            "unresolved".to_owned()
        )]
    );
    let shop_cfg = std::fs::read_to_string(r.env.lib(&format!("config/{shop}.json"))).unwrap();
    assert!(!shop_cfg.contains("extra.example.com"));
}

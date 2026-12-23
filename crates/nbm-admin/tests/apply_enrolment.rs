#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `clients[].enrolment` and `spec.limits` in `realm.apply` (contract §6.5).
mod common;
use common::apply::*;
use nbm_store::limits::RANGES;
use serde_json::{json, Value};

fn spec_with(enrolment: Option<Value>) -> Value {
    let mut s = shop_spec();
    if let Some(e) = enrolment {
        s["clients"][0]["enrolment"] = e;
    }
    s
}

async fn refused_at(l: &Live, rev: u64, spec: Value) -> (String, Option<String>) {
    refused(&l.apply(args("shop", rev, spec, None)).await)
}

#[tokio::test]
async fn enrolment_roles_must_be_allowed_roles() {
    let l = live().await;
    l.create_shop().await;
    let mut s = shop_spec();
    s["roles"] = json!(["admin", "member", "guest"]);
    s["clients"][0]["enrolment"] = json!({"roles": ["member", "guest"]});
    let (code, field) = refused_at(&l, 1, s).await;
    assert_eq!(
        (code.as_str(), field.as_deref()),
        (
            "invalid_value",
            Some("/args/spec/clients/0/enrolment/roles/1")
        )
    );
}

#[tokio::test]
async fn enrolment_duplicate_roles_refused() {
    let l = live().await;
    l.create_shop().await;
    let (code, field) = refused_at(
        &l,
        1,
        spec_with(Some(json!({"roles": ["member", "member"]}))),
    )
    .await;
    assert_eq!(
        (code.as_str(), field.as_deref()),
        (
            "invalid_value",
            Some("/args/spec/clients/0/enrolment/roles/1")
        )
    );
}

#[tokio::test]
async fn enrolment_needs_a_redirect_uri() {
    let l = live().await;
    l.create_shop().await;
    let mut s = shop_spec();
    s["clients"] = json!([
        client("shop", &["https://shop.example.com/auth/callback"], &["admin", "member"], json!([])),
        {"label": "gateonly", "redirect_uris": [], "post_logout_redirect_uris": [],
         "allowed_roles": ["member"], "gate_routes": [],
         "enrolment": {"roles": ["member"]}}
    ]);
    let (code, field) = refused_at(&l, 1, s).await;
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("invalid_value", Some("/args/spec/clients/1/enrolment"))
    );
}

#[tokio::test]
async fn enrolment_roles_cap_16() {
    let l = live().await;
    l.create_shop().await;
    let roles: Vec<String> = (0..17).map(|i| format!("r{i}")).collect();
    let mut s = shop_spec();
    s["roles"] = json!(roles);
    s["clients"][0]["allowed_roles"] = json!(roles);
    s["clients"][0]["gate_routes"] = json!([]);
    s["clients"][0]["enrolment"] = json!({"roles": roles});
    let (code, field) = refused_at(&l, 1, s).await;
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("cap_exceeded", Some("/args/spec/clients/0/enrolment/roles"))
    );
}

#[tokio::test]
async fn enrolment_without_roles_is_missing_field() {
    let l = live().await;
    l.create_shop().await;
    let (code, field) = refused_at(&l, 1, spec_with(Some(json!({"name_hint": true})))).await;
    assert_eq!(
        (code.as_str(), field.as_deref()),
        (
            "missing_field",
            Some("/args/spec/clients/0/enrolment/roles")
        )
    );
}

#[tokio::test]
async fn limits_out_of_range_refused() {
    let l = live().await;
    l.create_shop().await;
    for (key, _, min, max) in RANGES {
        for bad in [min - 1, max + 1] {
            let mut s = shop_spec();
            s["limits"] = json!({ key: bad });
            let (code, field) = refused_at(&l, 1, s).await;
            assert_eq!(
                (code.as_str(), field),
                ("invalid_value", Some(format!("/args/spec/limits/{key}"))),
                "{key}={bad}"
            );
        }
    }
    // The bounds themselves are accepted.
    for (rev, pick) in [(1, 2usize), (2, 3)] {
        let block: serde_json::Map<String, Value> = RANGES
            .iter()
            .map(|r| (r.0.to_owned(), json!(if pick == 2 { r.2 } else { r.3 })))
            .collect();
        let mut s = shop_spec();
        s["limits"] = Value::Object(block);
        let r = ok("realm.apply", &l.apply(args("shop", rev, s, None)).await);
        assert_eq!(r["revision"], rev + 1);
    }
}

#[tokio::test]
async fn limits_unknown_key_refused() {
    let l = live().await;
    l.create_shop().await;
    let mut s = shop_spec();
    s["limits"] = json!({"surprise": 1});
    let (code, field) = refused_at(&l, 1, s).await;
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("unknown_field", Some("/args/spec/limits/surprise"))
    );
}

#[tokio::test]
async fn limits_omitted_on_update_keeps_present_replaces() {
    let l = live().await;
    l.create_shop().await;
    let mut s = shop_spec();
    s["limits"] = json!({"ceremonies_per_ip": 50, "authorize_per_ip_per_min": 100});
    let r = ok("realm.apply", &l.apply(args("shop", 1, s, None)).await);
    assert_eq!(
        r["diff"]["realm"]["limits"],
        json!({"from": {}, "to": {"ceremonies_per_ip": 50, "authorize_per_ip_per_min": 100}})
    );
    // Omitted: kept, no change.
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, shop_spec(), None)).await,
    );
    assert_eq!(
        (r["revision"].clone(), r["diff"]["realm"].clone()),
        (json!(2), json!({}))
    );
    // Present: the whole block is replaced; an omitted key is the default again.
    let mut s = shop_spec();
    s["limits"] = json!({"ceremonies_per_ip": 60});
    let r = ok("realm.apply", &l.apply(args("shop", 2, s, None)).await);
    assert_eq!(
        r["diff"]["realm"]["limits"],
        json!({"from": {"ceremonies_per_ip": 50, "authorize_per_ip_per_min": 100},
               "to": {"ceremonies_per_ip": 60}})
    );
    // `{}` clears the block and writes no `limits` key.
    let mut s = shop_spec();
    s["limits"] = json!({});
    let r = ok("realm.apply", &l.apply(args("shop", 3, s, None)).await);
    assert_eq!(
        r["diff"]["realm"]["limits"],
        json!({"from": {"ceremonies_per_ip": 60}, "to": {}})
    );
    let id = l.status("shop").await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let lines = l.journal_lines(&id);
    assert!(lines.last().unwrap()["subject"]["config"]["realm"]
        .get("limits")
        .is_none());
}

#[tokio::test]
async fn listed_client_without_enrolment_loses_it() {
    let l = live().await;
    l.create_shop().await;
    let r = ok(
        "realm.apply",
        &l.apply(args(
            "shop",
            1,
            spec_with(Some(json!({"roles": ["member"]}))),
            None,
        ))
        .await,
    );
    assert_eq!(
        r["diff"]["clients_updated"][0]["fields"],
        json!(["enrolment"])
    );
    // Same enrolment again: no change.
    let r = ok(
        "realm.apply",
        &l.apply(args(
            "shop",
            2,
            spec_with(Some(json!({"roles": ["member"]}))),
            None,
        ))
        .await,
    );
    assert_eq!(r["revision"], 2);
    // Listed without it: removed.
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, spec_with(None), None)).await,
    );
    assert_eq!(
        r["diff"]["clients_updated"][0]["fields"],
        json!(["enrolment"])
    );
    assert_eq!(r["revision"], 3);
}

#[tokio::test]
async fn unused_features_journal_like_contract_1() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap();
    let text = std::fs::read_to_string(l.env.journal_path(id)).unwrap();
    assert!(
        !text.contains("enrolment") && !text.contains("limits"),
        "{text}"
    );
    let cfg = std::fs::read_to_string(l.env.lib(&format!("config/{id}.json"))).unwrap();
    assert!(
        !cfg.contains("enrolment") && !cfg.contains("limits"),
        "{cfg}"
    );
}

#[tokio::test]
async fn realm_applied_carries_enrolment_and_set_limits_only() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap();
    let mut s = spec_with(Some(
        json!({"roles": ["member", "admin"], "name_hint": false}),
    ));
    s["limits"] = json!({"ceremonies_per_ip": 50});
    ok("realm.apply", &l.apply(args("shop", 1, s, None)).await);
    let lines = l.journal_lines(id);
    let cfg = &lines.last().unwrap()["subject"]["config"];
    assert_eq!(cfg["realm"]["limits"], json!({"ceremonies_per_ip": 50}));
    let app = cfg["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "app")
        .unwrap();
    assert_eq!(
        app["enrolment"],
        json!({"roles": ["admin", "member"], "name_hint": false})
    );
    // name_hint defaults to true.
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, spec_with(Some(json!({"roles": []}))), None))
            .await,
    );
    assert_eq!(r["revision"], 3);
    let lines = l.journal_lines(id);
    let cfg = &lines.last().unwrap()["subject"]["config"];
    let app = cfg["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "app")
        .unwrap();
    assert_eq!(app["enrolment"], json!({"roles": [], "name_hint": true}));
}

/// The journal quota is a realm limit; an apply that changes it brings the realm's marker up
/// to date at once.
#[tokio::test]
async fn an_apply_brings_the_journal_quota_marker_up_to_date() {
    let l = live().await;
    let created = l.create_shop().await;
    let id = nbm_types::RealmId::parse(created["realm_id"].as_str().unwrap()).unwrap();
    let marker = nbm_store::witness::witness_journal_full_path(&l.env.lib("witness"), &id);
    std::fs::write(&marker, b"").unwrap();
    let mut s = shop_spec();
    s["limits"] = json!({"journal_quota_mib": 2048});
    let r = ok("realm.apply", &l.apply(args("shop", 1, s, None)).await);
    assert_eq!(
        r["diff"]["realm"]["limits"]["to"],
        json!({"journal_quota_mib": 2048})
    );
    assert!(!marker.exists());
}

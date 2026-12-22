//! Every contract schema must compile as draft 2020-12, with `$ref`s between
//! the files resolved through their `$id`s.
#![allow(clippy::expect_used, clippy::panic)]
use serde_json::{json, Value};

fn check_dir(files: &[(String, Value)], base: &str) {
    assert!(!files.is_empty(), "no schemas found for {base}");
    for (name, value) in files {
        let id = value
            .get("$id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{name} has no $id"));
        assert_eq!(
            id,
            format!("{base}{name}"),
            "{name}: $id does not match its file name"
        );
        nbm_testkit::compile_among(files, value)
            .unwrap_or_else(|e| panic!("{name} does not compile: {e}"));
    }
}

#[test]
fn every_contract_schema_compiles_as_draft_2020_12() {
    check_dir(&nbm_testkit::load_all(), nbm_testkit::id_base());
    assert_eq!(
        nbm_testkit::id_base(),
        "https://niobiumm.example/contract/v2/"
    );
}

/// The resource budget a control plane reads (§2.5) is valid against its schema.
#[test]
fn resource_budget_matches_its_schema() {
    // Beside the data file, not in schemas/: the admin-socket schemas are unchanged since 2.1.
    let dir = nbm_testkit::schema_dir().join("..");
    let schema: Value = serde_json::from_slice(
        &std::fs::read(dir.join("resource-budget.schema.json")).expect("schema readable"),
    )
    .expect("schema parses");
    let budget: Value = serde_json::from_slice(
        &std::fs::read(dir.join("resource-budget.json")).expect("budget readable"),
    )
    .expect("budget parses");
    let v = nbm_testkit::compile(&schema).expect("schema compiles");
    let errors: Vec<String> = v.iter_errors(&budget).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "resource-budget.json: {errors:?}");
}

fn apply_args(client_extra: Value, limits: Option<Value>) -> Value {
    let mut client = json!({
        "label": "shop", "redirect_uris": ["https://shop.example.com/cb"],
        "post_logout_redirect_uris": [], "allowed_roles": ["member"], "gate_routes": []
    });
    if let (Some(c), Some(e)) = (client.as_object_mut(), client_extra.as_object()) {
        c.extend(e.clone());
    }
    let mut spec = json!({
        "auth_host": "auth.example.com", "display_name": "Shop",
        "roles": ["member"], "clients": [client]
    });
    if let (Some(s), Some(l)) = (spec.as_object_mut(), limits) {
        s.insert("limits".into(), l);
    }
    json!({"realm": "shop", "expected_revision": 0, "spec": spec, "mint_for": "shop"})
}

#[test]
fn apply_args_schema_accepts_enrolment_and_limits() {
    let ok = apply_args(
        json!({"enrolment": {"roles": ["member"], "name_hint": true}}),
        Some(json!({"ceremonies_per_ip": 50, "live_enrolments_per_realm": 20000})),
    );
    nbm_testkit::assert_args("realm.apply", &ok);
    let low = apply_args(json!({}), Some(json!({"ceremonies_per_ip": 5})));
    assert!(!nbm_testkit::args_errors("realm.apply", &low).is_empty());
    let unknown = apply_args(json!({}), Some(json!({"ceremonies_per_cookie": 3})));
    assert!(!nbm_testkit::args_errors("realm.apply", &unknown).is_empty());
    let many = apply_args(
        json!({"enrolment": {"roles": (0..17).map(|i| format!("r{i}")).collect::<Vec<_>>()}}),
        None,
    );
    assert!(!nbm_testkit::args_errors("realm.apply", &many).is_empty());
}

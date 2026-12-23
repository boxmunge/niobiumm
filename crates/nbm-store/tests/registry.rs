#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod fixtures;
use fixtures::*;
use nbm_store::{read_registry, write_registry, PendingRealm, Registry, RegistryState};
use nbm_types::{ErrorCode, Host, RealmSlug};

#[test]
fn registry_roundtrip_and_pending() {
    let a = sample_config(REALM_A, "shop", "shop.example.com", &["app.example.com"]);
    let pending = PendingRealm {
        realm_id: realm(REALM_B),
        slug: RealmSlug::parse("blog").unwrap(),
        auth_host: Host::parse("blog.example.com").unwrap(),
        gate_hosts: vec![Host::parse("b.example.com").unwrap()],
        state: RegistryState::AwaitingFinalise,
    };
    let reg = Registry::build(&[a], &[pending]).unwrap();
    let d = tempfile::tempdir().unwrap();
    write_registry(d.path(), &reg).unwrap();
    let text = std::fs::read_to_string(d.path().join("registry.json")).unwrap();
    assert!(text.contains(r#""state":"awaiting_finalise""#), "{text}");
    assert!(text.contains(r#""state":"ready""#));
    assert_eq!(read_registry(d.path()).unwrap(), reg);
    assert_eq!(reg.gate_hosts.len(), 2);
}

#[test]
fn registry_refuses_shared_gate_host() {
    let a = sample_config(REALM_A, "shop", "shop.example.com", &["app.example.com"]);
    let b = sample_config(REALM_B, "blog", "blog.example.com", &["app.example.com"]);
    let e = Registry::build(&[a, b], &[]).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert!(
        e.message.contains(REALM_A) && e.message.contains(REALM_B),
        "{e}"
    );
    assert!(e.message.contains("app.example.com"));
}

#[test]
fn registry_refuses_gate_host_that_is_an_auth_host() {
    let a = sample_config(REALM_A, "shop", "shop.example.com", &["app.example.com"]);
    let b = sample_config(REALM_B, "blog", "app.example.com", &[]);
    let e = Registry::build(&[a, b], &[]).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert!(e.message.contains("app.example.com"));
}

#[test]
fn registry_refuses_duplicate_slug() {
    let a = sample_config(REALM_A, "shop", "shop.example.com", &[]);
    let b = sample_config(REALM_B, "shop", "other.example.com", &[]);
    assert!(Registry::build(&[a, b], &[]).is_err());
}

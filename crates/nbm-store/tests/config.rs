#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod fixtures;
use fixtures::*;
use nbm_store::{read_config, write_config, RealmConfig};
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn config_roundtrip_is_canonical() {
    let d = tempfile::tempdir().unwrap();
    let cfg = sample_config(REALM_A, "shop", "shop.example.com", &["app.example.com"]);
    write_config(d.path(), &cfg).unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let first = fs::read(&p).unwrap();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o640
    );
    let back = read_config(&p, &realm(REALM_A)).unwrap();
    assert_eq!(back, cfg);
    write_config(d.path(), &back).unwrap();
    assert_eq!(fs::read(&p).unwrap(), first);
}

#[test]
fn config_unknown_field_refused() {
    let d = tempfile::tempdir().unwrap();
    let cfg = sample_config(REALM_A, "shop", "shop.example.com", &[]);
    write_config(d.path(), &cfg).unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    v["realm"]["surprise"] = 1.into();
    fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let e = read_config(&p, &realm(REALM_A)).unwrap_err();
    assert!(e.message.contains(&format!("{REALM_A}.json")), "{e}");
    assert!(e.message.contains("surprise"), "{e}");
}

#[test]
fn config_wrong_realm_refused() {
    let d = tempfile::tempdir().unwrap();
    write_config(
        d.path(),
        &sample_config(REALM_A, "shop", "s.example.com", &[]),
    )
    .unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let e = read_config(&p, &realm(REALM_B)).unwrap_err();
    assert!(
        e.message.contains(REALM_A) && e.message.contains(REALM_B),
        "{e}"
    );
}

#[test]
fn config_symlink_and_oversize_refused() {
    let d = tempfile::tempdir().unwrap();
    write_config(
        d.path(),
        &sample_config(REALM_A, "shop", "s.example.com", &[]),
    )
    .unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let link = d.path().join("link.json");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(read_config(&link, &realm(REALM_A))
        .unwrap_err()
        .message
        .contains("symbolic link"));
    let big = d.path().join("big.json");
    fs::write(&big, vec![b' '; 4 * 1024 * 1024 + 1]).unwrap();
    assert!(read_config(&big, &realm(REALM_A))
        .unwrap_err()
        .message
        .contains("4 MiB"));
}

#[test]
fn config_bad_brand_names_pointer() {
    let d = tempfile::tempdir().unwrap();
    write_config(
        d.path(),
        &sample_config(REALM_A, "shop", "s.example.com", &[]),
    )
    .unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    v["realm"]["brand"] = serde_json::json!({"font": "comic"});
    fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
    let e = read_config(&p, &realm(REALM_A)).unwrap_err();
    assert!(e.message.contains(&format!("{REALM_A}.json")), "{e}");
}

#[test]
fn journal_view_has_no_secret_hashes() {
    let cfg = sample_config(REALM_A, "shop", "s.example.com", &[]);
    assert!(cfg.clients.iter().any(|c| c.secret_hash.is_some()));
    let view = cfg.journal_view().unwrap();
    let text = serde_json::to_string(&view).unwrap();
    assert!(!text.contains("secret_hash") && !text.contains("prev_secret_hash"));
    assert!(!text.contains("public_jwk"), "keys are not journaled");
    assert!(text.contains("client_id"));
}

#[test]
fn atomic_write_failure_leaves_old_file() {
    let d = tempfile::tempdir().unwrap();
    let cfg = sample_config(REALM_A, "shop", "s.example.com", &[]);
    write_config(d.path(), &cfg).unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let old = fs::read(&p).unwrap();
    let mut newer = cfg.clone();
    newer.realm.revision = 2;
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let r = write_config(d.path(), &newer);
    fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(r.is_err());
    assert_eq!(fs::read(&p).unwrap(), old);
}

#[test]
fn journal_view_omits_keys_keeps_gate_and_rotation_fields() {
    let cfg = sample_config(REALM_A, "shop", "s.example.com", &[]);
    let v = cfg.journal_view().unwrap();
    assert!(v.get("keys").is_none());
    let clients = v["clients"].as_array().unwrap();
    assert!(clients.iter().any(|c| c["kind"] == "gate"));
    let app = clients.iter().find(|c| c["kind"] == "app").unwrap();
    assert_eq!(app["prev_valid_until"], 1_700_000_500u64);
    assert_eq!(app["secret_rotated_at"], 1_700_000_100u64);
    assert_eq!(app["secrets_invalidated"], false);
}

#[test]
fn config_client_kinds_and_labels_checked() {
    use nbm_types::Label;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let base = sample_config(REALM_A, "shop", "s.example.com", &[]);
    let refused = |cfg: &nbm_store::RealmConfig, why: &str| {
        write_config(d.path(), cfg).unwrap();
        let e = read_config(&p, &realm(REALM_A)).unwrap_err();
        assert!(e.message.contains(why), "{e}");
    };
    let mut c = base.clone();
    c.clients[1].label = Some(Label::parse("gate").unwrap());
    refused(&c, "wrong label or secret");
    let mut c = base.clone();
    c.clients[0].label = None;
    refused(&c, "wrong label or secret");
    let mut c = base.clone();
    c.clients.remove(1);
    refused(&c, "0 gate clients");
    let mut c = base.clone();
    let mut twin = c.clients[0].clone();
    twin.client_id = nbm_types::ClientId::parse("cl_01jf0000000000000000000009").unwrap();
    c.clients.push(twin);
    refused(&c, "two clients are labelled web");
}

#[test]
fn enrolment_and_limits_roundtrip_and_stay_absent_when_unset() {
    use nbm_store::limits::{Limits, RANGES};
    use nbm_store::EnrolmentCfg;
    let d = tempfile::tempdir().unwrap();
    let mut cfg = sample_config(REALM_A, "shop", "shop.example.com", &[]);
    let plain = serde_json::to_string(&cfg).unwrap();
    assert!(!plain.contains("enrolment") && !plain.contains("limits"));
    cfg.realm.limits = Some(Limits {
        ceremonies_per_ip: Some(50),
        ..Limits::default()
    });
    cfg.clients[0].enrolment = Some(EnrolmentCfg {
        roles: vec![],
        name_hint: true,
    });
    write_config(d.path(), &cfg).unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    assert_eq!(read_config(&p, &realm(REALM_A)).unwrap(), cfg);
    let text = fs::read_to_string(&p).unwrap();
    assert!(
        text.contains(r#""limits":{"ceremonies_per_ip":50}"#),
        "{text}"
    );
    let eff = cfg.realm.limits.as_ref().unwrap().effective();
    assert_eq!(
        (eff.ceremonies_per_ip, eff.authorize_per_ip_per_min),
        (50, 600)
    );
    assert_eq!(
        Limits::default()
            .effective()
            .enrolments_per_client_per_10min,
        RANGES[0].1
    );
}

#[test]
fn all_eight_effective_defaults() {
    use nbm_store::limits::{Limits, RANGES};
    let e = Limits::default().effective();
    let got = [
        e.enrolments_per_client_per_10min,
        e.live_enrolments_per_realm,
        e.ceremony_starts_per_ip_per_min,
        e.ceremonies_per_ip,
        e.ceremonies_per_realm,
        e.failures_per_ip_per_10min,
        e.authorize_per_ip_per_min,
        e.journal_quota_mib,
    ];
    assert_eq!(got, [1_000, 20_000, 300, 200, 20_000, 300, 600, 1_024]);
    assert_eq!(got, RANGES.map(|r| r.1));
}

#[test]
fn unused_features_match_the_contract_1_bytes() {
    let d = tempfile::tempdir().unwrap();
    let cfg = sample_config(REALM_A, "shop", "shop.example.com", &[]);
    write_config(d.path(), &cfg).unwrap();
    let bytes = fs::read_to_string(d.path().join(format!("{REALM_A}.json"))).unwrap();
    assert_eq!(bytes, GOLDEN_CONFIG, "{bytes}");
    let applied = nbm_types::canonical_json(&cfg.journal_view().unwrap());
    assert_eq!(String::from_utf8(applied).unwrap(), GOLDEN_APPLIED);
}

#[test]
fn stored_limits_outside_their_range_are_a_damaged_config() {
    use nbm_store::limits::Limits;
    let d = tempfile::tempdir().unwrap();
    let mut cfg = sample_config(REALM_A, "shop", "shop.example.com", &[]);
    cfg.realm.limits = Some(Limits {
        ceremonies_per_ip: Some(0),
        ..Limits::default()
    });
    write_config(d.path(), &cfg).unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    let e = read_config(&p, &realm(REALM_A)).unwrap_err();
    assert_eq!(e.code, nbm_types::ErrorCode::RealmNotReady);
    assert!(e.message.contains("ceremonies_per_ip is 0"), "{e}");
}

#[test]
fn enrolment_roles_outside_allowed_roles_are_a_damaged_config() {
    use nbm_store::EnrolmentCfg;
    let d = tempfile::tempdir().unwrap();
    let mut cfg = sample_config(REALM_A, "shop", "shop.example.com", &[]);
    let role = cfg.clients[0].allowed_roles[0].clone();
    cfg.clients[0].enrolment = Some(EnrolmentCfg {
        roles: vec![role],
        name_hint: false,
    });
    write_config(d.path(), &cfg).unwrap();
    let p = d.path().join(format!("{REALM_A}.json"));
    read_config(&p, &realm(REALM_A)).unwrap();
    cfg.clients[0].allowed_roles.clear();
    write_config(d.path(), &cfg).unwrap();
    let e = read_config(&p, &realm(REALM_A)).unwrap_err();
    assert_eq!(e.code, nbm_types::ErrorCode::RealmNotReady);
    assert!(e.message.contains("not allowed to carry it"), "{e}");
}

/// What contract 1 wrote for a realm that uses neither enrolment nor limits.
const GOLDEN_CONFIG: &str = r#"{"clients":[{"allowed_roles":["staff"],"client_id":"cl_01jf0000000000000000000002","kind":"app","label":"web","post_logout_redirect_uris":[],"prev_secret_hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","prev_valid_until":1700000500,"redirect_uris":["https://app.example.com/cb"],"secret_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","secret_rotated_at":1700000100,"secrets_invalidated":false},{"allowed_roles":[],"client_id":"cl_01jf0000000000000000000003","kind":"gate","label":null,"post_logout_redirect_uris":[],"prev_secret_hash":null,"prev_valid_until":null,"redirect_uris":[],"secret_hash":null,"secret_rotated_at":null,"secrets_invalidated":false}],"gate_routes":[],"keys":[{"activated_at":1700000000,"created_at":1700000000,"kid":"k1","public_jwk":{"alg":"ES256","crv":"P-256","kid":"k1","kty":"EC","use":"sig","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"retired_at":null,"retiring_at":null,"state":"active"}],"realm":{"absolute_seconds":86400,"auth_host":"shop.example.com","brand":{"font":"system-serif","logo":{"alt":"Shop","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"created_at":1700000000,"display_name":"Shop","idle_seconds":3600,"issuer":"https://shop.example.com/r/shop","realm_id":"rlm_01jf0000000000000000000000","revision":1,"slug":"shop"},"roles":[{"created_at":1700000000,"disabled_at":null,"name":"staff","state":"active"}]}"#;
/// The same realm as a `realm.applied` line carries it.
const GOLDEN_APPLIED: &str = r#"{"clients":[{"allowed_roles":["staff"],"client_id":"cl_01jf0000000000000000000002","kind":"app","label":"web","post_logout_redirect_uris":[],"prev_valid_until":1700000500,"redirect_uris":["https://app.example.com/cb"],"secret_rotated_at":1700000100,"secrets_invalidated":false},{"allowed_roles":[],"client_id":"cl_01jf0000000000000000000003","kind":"gate","label":null,"post_logout_redirect_uris":[],"prev_valid_until":null,"redirect_uris":[],"secret_rotated_at":null,"secrets_invalidated":false}],"gate_routes":[],"realm":{"absolute_seconds":86400,"auth_host":"shop.example.com","brand":{"font":"system-serif","logo":{"alt":"Shop","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"created_at":1700000000,"display_name":"Shop","idle_seconds":3600,"issuer":"https://shop.example.com/r/shop","realm_id":"rlm_01jf0000000000000000000000","revision":1,"slug":"shop"},"roles":[{"created_at":1700000000,"disabled_at":null,"name":"staff","state":"active"}]}"#;

#[test]
fn journal_view_round_trips_without_secrets_and_keys() {
    let cfg = sample_config(REALM_A, "shop", "shop.example.com", &["app.example.com"]);
    let mut expect = cfg.clone();
    expect.keys.clear();
    for c in &mut expect.clients {
        c.secret_hash = None;
        c.prev_secret_hash = None;
    }
    let back = RealmConfig::from_journal_view(&cfg.journal_view().unwrap()).unwrap();
    assert_eq!(back, expect);
    let mut v = cfg.journal_view().unwrap();
    v["realm"]["surprise"] = 1.into();
    let e = RealmConfig::from_journal_view(&v).unwrap_err();
    assert_eq!(e.code, nbm_types::ErrorCode::Internal);
    assert!(
        e.message
            .contains("the journal's configuration doesn't parse"),
        "{e}"
    );
}

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
use nbm_store::{
    ClientEntry, ClientKind, GateRouteEntry, KeyEntry, KeyState, RealmConfig, RealmSettings,
    RoleEntry, RoleState,
};
use nbm_types::{
    Brand, ClientId, Host, Label, RealmId, RealmSlug, RedirectUri, RoleName, RouteId, Sha256Hex,
};
use serde_json::json;

pub const REALM_A: &str = "rlm_01jf0000000000000000000000";
pub const REALM_B: &str = "rlm_01jf0000000000000000000001";

pub fn realm(s: &str) -> RealmId {
    RealmId::parse(s).unwrap()
}

pub fn hash(c: char) -> Sha256Hex {
    Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
}

pub fn sample_config(id: &str, slug: &str, auth_host: &str, gate_hosts: &[&str]) -> RealmConfig {
    let brand = Brand::from_value(
        &json!({"font": "system-serif", "logo": {"sha256": hash('a').as_str(), "alt": "Shop"}}),
        "/realm/brand",
    )
    .unwrap();
    let role = RoleName::parse("staff").unwrap();
    let jwk = serde_json::from_value(json!({
        "kty": "EC", "crv": "P-256", "x": "A".repeat(43), "y": "A".repeat(43),
        "kid": "k1", "alg": "ES256", "use": "sig"
    }))
    .unwrap();
    RealmConfig {
        realm: RealmSettings {
            realm_id: realm(id),
            slug: RealmSlug::parse(slug).unwrap(),
            auth_host: Host::parse(auth_host).unwrap(),
            issuer: format!("https://{auth_host}/r/{slug}"),
            display_name: "Shop".into(),
            idle_seconds: 3600,
            absolute_seconds: 86400,
            brand,
            revision: 1,
            created_at: 1_700_000_000,
            limits: None,
        },
        roles: vec![RoleEntry {
            name: role.clone(),
            state: RoleState::Active,
            disabled_at: None,
            created_at: 1_700_000_000,
        }],
        clients: vec![
            ClientEntry {
                client_id: ClientId::parse("cl_01jf0000000000000000000002").unwrap(),
                label: Some(Label::parse("web").unwrap()),
                kind: ClientKind::App,
                secret_hash: Some(hash('b')),
                prev_secret_hash: Some(hash('c')),
                prev_valid_until: Some(1_700_000_500),
                secret_rotated_at: Some(1_700_000_100),
                secrets_invalidated: false,
                redirect_uris: vec![RedirectUri::parse("https://app.example.com/cb").unwrap()],
                post_logout_redirect_uris: vec![],
                allowed_roles: vec![role.clone()],
                enrolment: None,
            },
            ClientEntry {
                client_id: ClientId::parse("cl_01jf0000000000000000000003").unwrap(),
                label: None,
                kind: ClientKind::Gate,
                secret_hash: None,
                prev_secret_hash: None,
                prev_valid_until: None,
                secret_rotated_at: None,
                secrets_invalidated: false,
                redirect_uris: vec![],
                post_logout_redirect_uris: vec![],
                allowed_roles: vec![],
                enrolment: None,
            },
        ],
        gate_routes: gate_hosts
            .iter()
            .enumerate()
            .map(|(i, h)| GateRouteEntry {
                host: Host::parse(h).unwrap(),
                route_id: RouteId::parse(&format!("r{i}")).unwrap(),
                client_id: ClientId::parse("cl_01jf0000000000000000000003").unwrap(),
                roles: vec![role.clone()],
            })
            .collect(),
        keys: vec![KeyEntry {
            kid: "k1".into(),
            public_jwk: jwk,
            state: KeyState::Active,
            created_at: 1_700_000_000,
            activated_at: Some(1_700_000_000),
            retiring_at: None,
            retired_at: None,
        }],
    }
}

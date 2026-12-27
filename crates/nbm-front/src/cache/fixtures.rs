//! Shared test fixtures for the cache modules.
#![allow(clippy::unwrap_used)]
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
pub const REALM_C: &str = "rlm_01jf0000000000000000000002";

pub fn realm(s: &str) -> RealmId {
    RealmId::parse(s).unwrap()
}

/// Creates a store and opens it once as admin does, which makes the `-wal` and `-shm`
/// front waits for before it opens a store.
pub fn create_store(
    path: &std::path::Path,
    id: &RealmId,
    gen: [u8; 32],
) -> Result<(), nbm_store::StoreError> {
    nbm_store::create_store(path, id, gen)?;
    nbm_store::open_store(path, id, nbm_store::OpenMode::Admin).map(drop)
}

fn hash(c: char) -> Sha256Hex {
    Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
}

pub fn sample_config(id: &str, slug: &str, auth: &str, gates: &[&str]) -> RealmConfig {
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
    let gate_client = ClientId::parse("cl_01jf0000000000000000000003").unwrap();
    RealmConfig {
        realm: RealmSettings {
            realm_id: realm(id),
            slug: RealmSlug::parse(slug).unwrap(),
            auth_host: Host::parse(auth).unwrap(),
            issuer: format!("https://{auth}/r/{slug}"),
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
                prev_secret_hash: None,
                prev_valid_until: None,
                secret_rotated_at: None,
                secrets_invalidated: false,
                redirect_uris: vec![RedirectUri::parse("https://app.example.com/cb").unwrap()],
                post_logout_redirect_uris: vec![],
                allowed_roles: vec![role.clone()],
                enrolment: None,
            },
            ClientEntry {
                client_id: gate_client,
                label: None,
                kind: ClientKind::Gate,
                secret_hash: None,
                prev_secret_hash: None,
                prev_valid_until: None,
                secret_rotated_at: None,
                secrets_invalidated: false,
                redirect_uris: gates
                    .iter()
                    .map(|h| {
                        RedirectUri::parse(&format!("https://{h}/__boxmunge/gate/callback"))
                            .unwrap()
                    })
                    .collect(),
                post_logout_redirect_uris: vec![],
                allowed_roles: vec![],
                enrolment: None,
            },
        ],
        gate_routes: gates
            .iter()
            .enumerate()
            .map(|(i, h)| GateRouteEntry {
                host: Host::parse(h).unwrap(),
                route_id: RouteId::parse(&format!("r{i}")).unwrap(),
                client_id: gate_client,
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

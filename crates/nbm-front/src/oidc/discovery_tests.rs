#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::{discovery, jwks};
use crate::ceremony::harness::Front;
use axum::http::StatusCode;
use nbm_jws::{thumbprint, PublicJwk, SigningKey};
use nbm_store::{KeyEntry, KeyState};
use serde_json::{json, Value};

fn expected() -> Value {
    json!({
        "issuer": "https://auth.example.com/r/shop",
        "authorization_endpoint": "https://auth.example.com/r/shop/authorize",
        "token_endpoint": "https://auth.example.com/r/shop/token",
        "userinfo_endpoint": "https://auth.example.com/r/shop/userinfo",
        "jwks_uri": "https://auth.example.com/r/shop/jwks",
        "end_session_endpoint": "https://auth.example.com/r/shop/end-session",
        "revocation_endpoint": "https://auth.example.com/r/shop/revoke",
        "nbm_enrolment_endpoint": "https://auth.example.com/r/shop/enrol",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "offline_access"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid", "azp", "name", "roles"],
        "prompt_values_supported": ["none", "login"],
        "authorization_response_iss_parameter_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false
    })
}

#[tokio::test]
async fn discovery_exact_document() {
    let front = Front::new();
    let mut b = front.browser();
    let (status, text, h) = b.get("/r/shop/.well-known/openid-configuration").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "max-age=300");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected());
}

#[test]
fn discovery_no_dpop() {
    let doc = discovery::document("https://auth.example.com/r/shop");
    assert!(!doc.to_string().to_lowercase().contains("dpop"));
}

fn jwk(seed: u8) -> PublicJwk {
    let mut j = SigningKey::from_scalar_bytes(&[seed + 1; 32])
        .unwrap()
        .public_jwk();
    j.kid = thumbprint(&j);
    j
}

fn entry(seed: u8, state: KeyState) -> KeyEntry {
    let j = jwk(seed);
    KeyEntry {
        kid: j.kid.clone(),
        public_jwk: j,
        state,
        created_at: 1,
        activated_at: None,
        retiring_at: None,
        retired_at: None,
    }
}

#[tokio::test]
async fn jwks_lists_next_active_retiring_only() {
    let front = Front::new();
    let mut cfg = (*front.config()).clone();
    // Listed out of state order on purpose.
    cfg.keys = vec![
        entry(0, KeyState::Retired),
        entry(1, KeyState::Retiring),
        entry(2, KeyState::Active),
        entry(3, KeyState::Next),
    ];
    let got = jwks::keys(&cfg);
    let keys = got["keys"].as_array().unwrap();
    let kids: Vec<&str> = keys.iter().map(|k| k["kid"].as_str().unwrap()).collect();
    assert_eq!(
        kids,
        [jwk(3).kid, jwk(2).kid, jwk(1).kid],
        "next, active, retiring"
    );
    assert!(!kids.contains(&jwk(0).kid.as_str()));
    for k in keys {
        assert_eq!(k["use"], "sig");
        assert_eq!(k["alg"], "ES256");
        let parsed: PublicJwk = serde_json::from_value(k.clone()).unwrap();
        assert_eq!(k["kid"], thumbprint(&parsed));
    }
}

#[tokio::test]
async fn jwks_endpoint_is_cacheable_json() {
    let front = Front::with_signer();
    let mut b = front.browser();
    let (status, text, h) = b.get("/r/shop/jwks").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "max-age=300");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["keys"].as_array().unwrap().len(), 1);
    assert_eq!(v, jwks::keys(&front.config()));
}

#[tokio::test]
async fn back_channel_503_is_json_when_not_ready() {
    let front = Front::new();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&front.env.config), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = nbm_store::RegistryState::AwaitingFinalise;
    }
    nbm_store::write_registry(&front.env.paths.config_dir(), &reg).unwrap();
    let mut b = front.browser();
    for p in ["token", "enrol", "revoke", "userinfo"] {
        let (status, body, h) = b.post_json(&format!("/r/shop/{p}"), json!({})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{p}");
        assert_eq!(h["content-type"], "application/json", "{p}");
        assert_eq!(h["retry-after"], "2", "{p}");
        let mut want = json!({"error":"temporarily_unavailable",
                   "error_description":"The identity service is not ready for this realm."});
        if p == "enrol" {
            want["field"] = Value::Null;
        }
        assert_eq!(body, want, "{p}");
    }
    let (status, text, h) = b.get("/r/shop/sign-in").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("data-page=\"maintenance\""), "{text}");
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
}

#[tokio::test]
async fn back_channel_503_is_json_when_config_missing() {
    let front = Front::new();
    std::fs::remove_file(
        front
            .env
            .paths
            .config_dir()
            .join(nbm_store::RealmConfig::file_name(&front.env.id)),
    )
    .unwrap();
    let mut b = front.browser();
    let (status, body, _) = b.post_json("/r/shop/token", json!({})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "temporarily_unavailable");
}

#[tokio::test]
async fn deeper_token_path_is_not_back_channel() {
    let front = Front::new();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&front.env.config), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = nbm_store::RegistryState::AwaitingFinalise;
    }
    nbm_store::write_registry(&front.env.paths.config_dir(), &reg).unwrap();
    let mut b = front.browser();
    let (status, text, _) = b.post_text("/r/shop/x/token", json!({})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("data-page=\"maintenance\""), "{text}");
}

#[tokio::test]
async fn jwks_endpoint_lists_a_next_key() {
    let front = Front::with_signer();
    let mut cfg = (*front.config()).clone();
    cfg.keys.push(entry(3, KeyState::Next));
    nbm_store::write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    let mut b = front.browser();
    let (_, text, _) = b.get("/r/shop/jwks").await;
    let v: Value = serde_json::from_str(&text).unwrap();
    let kids: Vec<&str> = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(kids.len(), 2);
    assert_eq!(kids[0], jwk(3).kid, "next sorts first");
}

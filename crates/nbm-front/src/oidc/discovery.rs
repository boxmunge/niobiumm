//! The discovery document (contract §4.2): exactly the contract's members and values, with
//! the URLs built from the issuer.
use crate::http::state::AppState;
use crate::oidc::json_response;
use crate::realm_ctx::RealmCtx;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};

/// The document for `issuer`.
#[must_use]
pub fn document(issuer: &str) -> Value {
    let at = |p: &str| format!("{issuer}/{p}");
    json!({
        "issuer": issuer,
        "authorization_endpoint": at("authorize"),
        "token_endpoint": at("token"),
        "userinfo_endpoint": at("userinfo"),
        "jwks_uri": at("jwks"),
        "end_session_endpoint": at("end-session"),
        "revocation_endpoint": at("revoke"),
        "nbm_enrolment_endpoint": at("enrol"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "offline_access"],
        "claims_supported": [
            "iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid", "azp",
            "name", "roles"
        ],
        "prompt_values_supported": ["none", "login"],
        "authorization_response_iss_parameter_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false,
    })
}

async fn serve(ctx: RealmCtx) -> Response {
    json_response(&document(&ctx.config.realm.issuer))
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/.well-known/openid-configuration", get(serve))
}

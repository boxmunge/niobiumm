//! The OIDC core: discovery, keys, authorize, the token endpoint and the enrolment back
//! channel (contract §4).
use crate::http::state::AppState;
use crate::mw::headers::Cacheable;
use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::HeaderValue;
use axum::response::Response;
use axum::Router;
use nbm_types::canonical_json;
use serde_json::Value;

pub mod authorize;
pub mod bearer;
#[cfg(feature = "test-hooks")]
pub mod conformance;
pub mod discovery;
pub mod end_session;
pub mod enrol;
pub mod enrolment;
pub mod jwks;
pub mod revoke;
pub mod token;
pub mod userinfo;

/// Discovery and the JWKS are public and change rarely: five minutes.
const CACHE: &str = "max-age=300";

/// A `200` canonical JSON response a verifier may cache for five minutes.
pub(crate) fn json_response(v: &Value) -> Response {
    let mut resp = Response::new(Body::from(canonical_json(v)));
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    resp.extensions_mut().insert(Cacheable);
    resp
}

/// The OIDC routes under `/r/{realm}`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(discovery::routes())
        .merge(jwks::routes())
        .merge(authorize::routes())
        .merge(token::routes())
        .merge(end_session::routes())
        .merge(revoke::routes())
        .merge(userinfo::routes())
        .merge(enrol::routes())
        .merge(enrolment::routes())
}

#[cfg(test)]
#[path = "conformance_tests.rs"]
mod conformance_tests;
#[cfg(test)]
#[path = "discovery_tests.rs"]
mod discovery_tests;
#[cfg(test)]
#[path = "harness_tests.rs"]
pub(crate) mod harness;
#[cfg(test)]
#[path = "shop_tests.rs"]
pub(crate) mod shop;

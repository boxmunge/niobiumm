//! Extractors for values the outermost layers put on every request. A handler mounted outside
//! those layers is a wiring bug: it is logged and answered `500`.
use crate::http::page::wiring_bug;
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::Response;

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        parts
            .extensions
            .get::<ClientIp>()
            .copied()
            .ok_or_else(|| wiring_bug(state, parts, "the client address"))
    }
}

impl FromRequestParts<AppState> for RequestId {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        parts
            .extensions
            .get::<RequestId>()
            .copied()
            .ok_or_else(|| wiring_bug(state, parts, "the request id"))
    }
}

#[cfg(test)]
#[path = "extract_tests.rs"]
mod tests;

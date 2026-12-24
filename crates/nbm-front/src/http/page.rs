//! The HTML pages every endpoint can fall back to: maintenance, error and throttled. Each is a
//! complete `text/html` document whose root is `<main data-page="…">`, with its style bound to
//! the request's CSP nonce.
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::mw::request_id::RequestId;
use crate::pages::{render, static_500, Page, PageCtx};
use crate::rate::Decision;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// `503`: the realm is out of service until an operator finishes a restore or an upgrade.
#[must_use]
pub fn maintenance(nonce: &CspNonce) -> Response {
    builtin(&Page::Maintenance, nonce)
}

/// `503` with `Retry-After: 1` for a page load that found no place: it says so and reloads
/// itself (a bounded number of times).
#[must_use]
pub fn busy(nonce: &CspNonce) -> Response {
    builtin(&Page::Busy, nonce)
}

/// A page for `status`, saying in one sentence what went wrong.
#[must_use]
pub fn error(status: StatusCode, nonce: &CspNonce) -> Response {
    builtin(&Page::Error(status), nonce)
}

/// `429` with `Retry-After: retry_after` (seconds).
#[must_use]
pub fn throttled(nonce: &CspNonce, retry_after: u64) -> Response {
    builtin(&Page::Throttled { retry_after }, nonce)
}

/// Maps a rate-limit decision to the throttled page, so a handler writes
/// `if let Err(r) = throttle(decision, &nonce) { return r; }`.
///
/// # Errors
/// The throttled page when `decision` is `Throttled`.
pub fn throttle(decision: Decision, nonce: &CspNonce) -> Result<(), Response> {
    match decision {
        Decision::Allowed => Ok(()),
        Decision::Throttled { retry_after } => Err(throttled(nonce, retry_after)),
    }
}

/// A built-in page cannot fail to render (`every_page_renders_for_every_look` proves it), so the
/// static `500` is a backstop for a defect, not a path.
pub(crate) fn builtin(page: &Page, nonce: &CspNonce) -> Response {
    let out = render(page, &PageCtx::builtin(nonce.clone()));
    debug_assert!(out.is_ok(), "a built-in page failed to render");
    out.unwrap_or_else(|_| {
        eprintln!("niobiumm-front: a built-in page failed to render; answered with the static 500");
        static_500(nonce)
    })
}

/// A `500` for a handler wired outside the layer that should have set `what`: a bug, logged.
pub(crate) fn wiring_bug(state: &AppState, parts: &Parts, what: &'static str) -> Response {
    let mut line = Line::new(
        Level::Error,
        "wiring_bug",
        format!("{what} is missing from the request: the route is mounted outside its layer"),
    );
    if let Some(id) = parts.extensions.get::<RequestId>() {
        line = line.request_id(id.0);
    }
    state.logger().emit(line);
    match parts.extensions.get::<CspNonce>() {
        Some(n) => error(StatusCode::INTERNAL_SERVER_ERROR, n),
        None => (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response(),
    }
}

/// The request's CSP nonce, set by the headers layer for every request.
impl FromRequestParts<AppState> for CspNonce {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        parts
            .extensions
            .get::<CspNonce>()
            .cloned()
            .ok_or_else(|| wiring_bug(state, parts, "the CSP nonce"))
    }
}

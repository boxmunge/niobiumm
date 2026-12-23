//! The login gate (contract §5): the check at `/gate/check`, the sign-in redirect through the
//! realm's gate client, the callback that finishes it, sign-out, and the gate's own pages.
pub mod callback;
pub mod check;
pub mod cookie;
pub mod redirect;
pub mod signout;

use crate::http::page;
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::pages::msg::Msg;
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use std::sync::Arc;

/// Row 2: a forwarded header the proxy should have set is missing or wrong.
pub const MISCONFIGURED: Page = notice(
    "gate-misconfigured",
    Msg::GateMisconfiguredTitle,
    Msg::GateMisconfiguredText,
);
/// Row 3: no gate route for this host and route, or the realm is gone.
pub const UNSET: Page = notice("gate-unset", Msg::GateUnsetTitle, Msg::GateUnsetText);
/// Row 4: the realm is awaiting finalise, or its store is newer than this build.
pub const RESTORING: Page = notice(
    "gate-restoring",
    Msg::GateRestoringTitle,
    Msg::GateRestoringText,
);
/// The signer is down: only starting or finishing a sign-in is affected.
pub const SIGNER_DOWN: Page = notice(
    "gate-signer-down",
    Msg::GateSignerDownTitle,
    Msg::GateSignerDownText,
);

/// The callback could not finish a sign-in: "Try again" links to `/`.
pub const FAILED: Page = Page::GateLink {
    status: StatusCode::BAD_REQUEST,
    marker: "gate-failed",
    title: Msg::GateFailedTitle,
    text: Msg::GateFailedText,
    link: Msg::GateFailedRetry,
};

/// The request's `Cookie` headers hold quoting that could hide a gate cookie inside another
/// cookie's value (`cookies::gate_hidden`): no gate cookie is read, and nothing is started,
/// until the member clears the site's cookies.
pub const COOKIE_UNREADABLE: Page = Page::Notice {
    status: StatusCode::BAD_REQUEST,
    marker: "gate-cookie-unreadable",
    title: Msg::GateCookieUnreadableTitle,
    text: Msg::GateCookieUnreadableText,
};

/// [`COOKIE_UNREADABLE`] in the realm's look, logged once a minute per realm. `hider` is the
/// name of the cookie whose quoting hides the gate cookie (`cookies::gate_hider`), never its
/// value.
#[must_use]
pub fn cookie_unreadable(
    state: &AppState,
    realm: &RealmCtx,
    nonce: &CspNonce,
    hider: &str,
) -> Response {
    state.logger().emit_coalesced(
        &format!("gate_cookie_unreadable {}", realm.realm_id),
        Line::new(
            Level::Warn,
            "gate_cookie_unreadable",
            format!(
                "a browser's cookies for a gate host hold quoting that could hide the gate \
                 cookie, opened in the value of cookie `{hider}`; it was asked to clear them"
            ),
        )
        .realm(&realm.slug),
    );
    let ctx = PageCtx::gate(nonce.clone(), Arc::clone(&realm.config));
    respond(&COOKIE_UNREADABLE, &ctx, state.logger())
}

const fn notice(marker: &'static str, title: Msg, text: Msg) -> Page {
    Page::Notice {
        status: StatusCode::SERVICE_UNAVAILABLE,
        marker,
        title,
        text,
    }
}

/// [`MISCONFIGURED`] in the built-in look. The client-IP layer is handed this function, so it
/// renders the gate's refusal without depending on the gate.
#[must_use]
pub fn misconfigured(nonce: &CspNonce) -> Response {
    page::builtin(&MISCONFIGURED, nonce)
}

/// [`SIGNER_DOWN`] with `Retry-After: 5`.
#[must_use]
pub fn signer_down(nonce: &CspNonce) -> Response {
    let mut resp = page::builtin(&SIGNER_DOWN, nonce);
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    resp
}

/// The gate client's redirect URI for protected host `host`, as admin derives it.
#[must_use]
pub fn callback_uri(host: &str) -> String {
    format!("https://{host}/__boxmunge/gate/callback")
}

/// The routes under `/__boxmunge/gate` on a gate host. The router mounts them ahead of the
/// gate tree's catch-all, behind `gate_host::layer`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/callback", get(callback::callback))
        .route("/signout", get(signout::get).post(signout::post))
}

#[cfg(test)]
#[path = "fixture_tests.rs"]
pub(crate) mod fixture;

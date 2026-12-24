//! `GET /r/<realm>/authorize` (contract §4.3): throttle, validate, then either sign on silently
//! from the realm session or seal the request into the transaction cookie and send the browser
//! to sign in, or to the enrolment page for a request carrying an app enrolment. The anonymous
//! path writes nothing.
pub mod issue;
pub mod params;
pub mod resume;
pub mod txn;

use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::ClientIp;
use crate::oidc::enrolment;
use crate::pages::{respond, Page, PageCtx};
use crate::rate::{self, Decision, RateKey};
use crate::realm_ctx::RealmCtx;
use crate::session::{self, SessionCtx};
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use nbm_types::{NbmError, RedirectUri, UserId};
use params::{Prompt, Refusal, Request};
use txn::{Pending, TooLarge};

const ROUTE: &str = "/r/{realm}/authorize";
const LOGIN_REQUIRED: &str = "The user must sign in.";
const ACCESS_DENIED: &str = "This account is disabled.";
const TOO_LARGE: &str = "The sign-in request is too large.";

/// A `302` to `to` with `pairs` and then the realm's `iss` form-urlencoded as its query.
/// Every authorize success and error redirect is built here, so `iss` is always present and
/// always last.
///
/// A registered redirect URI is printable ASCII with no query, and the serializer emits ASCII
/// only, so the header value always parses. If it ever does not, that broken invariant is
/// logged (a fixed line: no URI, no query) and answered with the `500` page.
#[must_use]
pub fn redirect(
    realm: &RealmCtx,
    ctx: &PageCtx,
    to: &RedirectUri,
    pairs: &[(&str, &str)],
) -> Response {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .append_pair("iss", &realm.config.realm.issuer)
        .finish();
    match HeaderValue::try_from(format!("{}?{query}", to.as_str())) {
        Ok(v) => (StatusCode::FOUND, [(LOCATION, v)]).into_response(),
        Err(_) => {
            realm.logger.emit_coalesced(
                "authorize_redirect_unbuildable",
                Line::new(
                    Level::Error,
                    "authorize_redirect_unbuildable",
                    "route /r/{realm}/authorize: the redirect Location is not a valid header \
                     value; a registered redirect URI broke its validation invariant",
                ),
            );
            respond(
                &Page::Error(StatusCode::INTERNAL_SERVER_ERROR),
                ctx,
                &realm.logger,
            )
        }
    }
}

async fn authorize(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    RawQuery(query): RawQuery,
    realm: RealmCtx,
    ctx: PageCtx,
    ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    let now = realm.clock.now();
    if let Err(r) = throttle(&state, &realm, &ctx, &ip) {
        return r;
    }
    let query = query.unwrap_or_default();
    #[cfg(feature = "test-hooks")]
    let query = state.conformance().with_challenge(&query);
    let req = match params::parse(&query, &realm.config) {
        Ok(r) => r,
        Err(r) => return refuse(&realm, &ctx, r),
    };
    let live = match session::current(&realm, &headers).await {
        Ok(s) => s,
        Err(e) => return unavailable(&realm, &ctx, ROUTE, &e),
    };
    let fresh = needs_fresh(&req, live.as_ref(), now);
    if req.prompt == Prompt::None && live.is_none() {
        // A session cookie held by a disabled member (a crash window) is `access_denied`.
        match session::held_by_inactive(&realm, &headers).await {
            Ok(true) => {
                let state = req.state.as_deref();
                return error(
                    &realm,
                    &ctx,
                    &req.redirect_uri,
                    "access_denied",
                    ACCESS_DENIED,
                    state,
                );
            }
            Ok(false) => {}
            Err(e) => return unavailable(&realm, &ctx, ROUTE, &e),
        }
    }
    if req.prompt == Prompt::None && (live.is_none() || fresh) {
        return error(
            &realm,
            &ctx,
            &req.redirect_uri,
            "login_required",
            LOGIN_REQUIRED,
            req.state.as_deref(),
        );
    }
    #[cfg(feature = "test-hooks")]
    if let Some(resp) = state
        .conformance()
        .autologin(&realm, &ctx, &req, live.as_ref(), fresh)
        .await
    {
        return resp;
    }
    // Found here, detached only once the transaction is sealed (see `seal_and_send`).
    let enrolment = match req.enrolment.as_deref() {
        None => None,
        Some(token) => match enrolment::find(&realm, req.client, token).await {
            Ok(Some(found)) => Some(found),
            Ok(None) => {
                let state = req.state.as_deref();
                return enrolment::refused(&realm, &ctx, &req.redirect_uri, state);
            }
            Err(e) => return unavailable(&realm, &ctx, ROUTE, &e),
        },
    };
    let min_auth = live
        .as_ref()
        .filter(|_| fresh)
        .map(|s| s.auth_time.saturating_add(1));
    let mut p = Pending::new(req, fresh, min_auth);
    p.enrolment = enrolment.as_ref().map(|f| f.id);
    // An enrolment always shows its page, even to a signed-in browser.
    match live {
        Some(s) if !fresh && p.enrolment.is_none() => {
            if let Err(r) = throttle_member(&state, &realm, &ctx, s.user_id) {
                return r;
            }
            match issue::code(&realm, &s, &p, &s.amr, None).await {
                Ok(Ok(code)) => issue::success(&realm, &ctx, &p, &code),
                Ok(Err(lost)) => {
                    let (code, description) = lost_error(lost);
                    error(
                        &realm,
                        &ctx,
                        &p.redirect_uri,
                        code,
                        description,
                        p.state.as_deref(),
                    )
                }
                Err(e) => unavailable(&realm, &ctx, ROUTE, &e),
            }
        }
        _ => seal_and_send(&state, &realm, &ctx, &headers, &p, enrolment.as_ref(), now).await,
    }
}

/// Seals `p` into the transaction cookie and sends the browser to its ceremony page.
///
/// The enrolment's token is detached last, once the transaction is sealed, so every answer
/// that sets no cookie leaves the token usable; the page that follows can be reloaded but the
/// request URL can't be replayed. A request without an enrolment never replaces a
/// transaction whose sign-up is still live and under way in this browser (see
/// `enrolment::pending`): the browser is sent back to that sign-up, which it can finish or
/// cancel.
async fn seal_and_send(
    state: &AppState,
    realm: &RealmCtx,
    ctx: &PageCtx,
    headers: &HeaderMap,
    p: &Pending,
    enrolment: Option<&enrolment::Found>,
    now: i64,
) -> Response {
    if enrolment.is_none() {
        match enrolment::pending(state, realm, headers).await {
            Ok(true) => return see_other(realm, ctx, ROUTE, enrolment::PATH, None),
            Ok(false) => {}
            Err(e) => return unavailable(realm, ctx, ROUTE, &e),
        }
    }
    let cookie = match txn::seal(state, realm, p, now) {
        Ok(Ok(cookie)) => cookie,
        Ok(Err(TooLarge)) => {
            let to = &p.redirect_uri;
            return error(
                realm,
                ctx,
                to,
                "invalid_request",
                TOO_LARGE,
                p.state.as_deref(),
            );
        }
        Err(e) => return unavailable(realm, ctx, ROUTE, &e),
    };
    if let Some(found) = enrolment {
        match enrolment::detach(realm, found).await {
            Ok(true) => {}
            Ok(false) => {
                let to = &p.redirect_uri;
                return enrolment::refused(realm, ctx, to, p.state.as_deref());
            }
            Err(e) => return unavailable(realm, ctx, ROUTE, &e),
        }
    }
    see_other(realm, ctx, ROUTE, ceremony_page(p), Some(&cookie))
}

/// The per-address authorize limit, which `/authorize` and its `continue` share: both can
/// issue a code, so both count, before any store access.
///
/// # Errors
/// The throttled page.
pub(crate) fn throttle(
    state: &AppState,
    realm: &RealmCtx,
    ctx: &PageCtx,
    ip: &ClientIp,
) -> Result<(), Response> {
    limited(state, realm, ctx, Counted::From(ip))
}

/// The same limit per member, counted just before a code is written, so one member's codes
/// are bounded whatever addresses they come from.
///
/// # Errors
/// The throttled page.
pub(crate) fn throttle_member(
    state: &AppState,
    realm: &RealmCtx,
    ctx: &PageCtx,
    user: UserId,
) -> Result<(), Response> {
    limited(state, realm, ctx, Counted::By(&RateKey::User(user)))
}

/// What an authorize request is counted under.
enum Counted<'a> {
    /// Its address keys.
    From(&'a ClientIp),
    /// A member's key.
    By(&'a RateKey),
}

fn limited(
    state: &AppState,
    realm: &RealmCtx,
    ctx: &PageCtx,
    counted: Counted<'_>,
) -> Result<(), Response> {
    let limit = realm
        .config
        .realm
        .effective_limits()
        .authorize_per_ip_per_min;
    let now = realm.clock.now();
    let authorize = &state.volume().authorize;
    let decision = match counted {
        Counted::From(ip) => authorize.allow_from(&realm.realm_id, ip, now, limit),
        Counted::By(key) => authorize.allow(&realm.realm_id, key, now, limit),
    };
    match decision {
        Decision::Allowed => Ok(()),
        Decision::Throttled { retry_after } => {
            rate::throttled_by(realm, Some("authorize_per_ip_per_min"));
            Err(respond(
                &Page::Throttled { retry_after },
                ctx,
                &realm.logger,
            ))
        }
    }
}

/// Whether the request needs a fresh ceremony: `prompt=login`, `max_age=0` (which OIDC Core
/// treats as `prompt=login`, whatever second the session authenticated in), or a session
/// authenticated more than `max_age` seconds ago.
fn needs_fresh(req: &Request, live: Option<&SessionCtx>, now: i64) -> bool {
    let stale = |s: &SessionCtx, max: u64| {
        u64::try_from(now.saturating_sub(s.auth_time)).is_ok_and(|age| age > max)
    };
    req.prompt == Prompt::Login
        || req.max_age == Some(0)
        || live.zip(req.max_age).is_some_and(|(s, max)| stale(s, max))
}

/// The error redirect for a session that stopped being live before its code was written.
pub(crate) fn lost_error(lost: issue::Lost) -> (&'static str, &'static str) {
    match lost {
        issue::Lost::Ended => ("login_required", LOGIN_REQUIRED),
        issue::Lost::Disabled => ("access_denied", ACCESS_DENIED),
    }
}

/// An error redirect with `state` when the request carried one.
pub(crate) fn error(
    realm: &RealmCtx,
    ctx: &PageCtx,
    to: &RedirectUri,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Response {
    let mut pairs = vec![("error", error), ("error_description", description)];
    if let Some(s) = state {
        pairs.push(("state", s));
    }
    redirect(realm, ctx, to, &pairs)
}

fn refuse(realm: &RealmCtx, ctx: &PageCtx, r: Refusal) -> Response {
    match r {
        Refusal::Page(broken) => respond(&Page::AuthorizeBroken(broken), ctx, &realm.logger),
        Refusal::Redirect {
            to,
            error: code,
            description,
            state,
        } => error(realm, ctx, &to, code, description, state.as_deref()),
    }
}

/// The page, under `/r/{realm}/`, whose ceremony a pending authorization waits for: the
/// enrolment page for an app enrolment, the sign-in page otherwise.
fn ceremony_page(p: &Pending) -> &'static str {
    if p.enrolment.is_some() {
        enrolment::PATH
    } else {
        "sign-in"
    }
}

/// `303` to the realm page at `path`, setting the transaction cookie when given. The slug is
/// validated, `path` is a constant and the cookie value is base64url, so both headers are
/// visible ASCII; if not, it fails closed.
pub(crate) fn see_other(
    realm: &RealmCtx,
    ctx: &PageCtx,
    route: &'static str,
    path: &str,
    cookie: Option<&str>,
) -> Response {
    let to = HeaderValue::try_from(format!("/r/{}/{path}", realm.slug));
    let cookie = cookie.map(HeaderValue::try_from).transpose();
    match (to, cookie) {
        (Ok(to), Ok(cookie)) => {
            let mut resp = (StatusCode::SEE_OTHER, [(LOCATION, to)]).into_response();
            if let Some(c) = cookie {
                resp.headers_mut().insert(SET_COOKIE, c);
            }
            resp
        }
        _ => unavailable(
            realm,
            ctx,
            route,
            &NbmError::new(
                nbm_types::ErrorCode::Internal,
                None,
                "the page Location or transaction cookie is not a valid header value",
                "report this as a bug",
            ),
        ),
    }
}

/// `503`: the session, store or randomness failed. Logs the error's code and message only.
pub(crate) fn unavailable(
    realm: &RealmCtx,
    ctx: &PageCtx,
    route: &'static str,
    e: &NbmError,
) -> Response {
    realm.logger.emit_coalesced(
        &format!("authorize_unavailable {}", realm.realm_id),
        Line::new(
            Level::Error,
            "authorize_unavailable",
            format!(
                "an authorize request could not be served: {}: {}",
                e.code.as_str(),
                e.message
            ),
        )
        .route(route)
        .realm(&realm.slug),
    );
    respond(
        &Page::Error(StatusCode::SERVICE_UNAVAILABLE),
        ctx,
        &realm.logger,
    )
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize))
        .merge(resume::routes())
}

#[cfg(test)]
#[path = "errors_tests.rs"]
mod errors_tests;
#[cfg(test)]
#[path = "flow_tests.rs"]
mod flow_tests;
#[cfg(test)]
#[path = "gate_client_tests.rs"]
mod gate_client_tests;
#[cfg(test)]
#[path = "params_tests.rs"]
mod params_tests;

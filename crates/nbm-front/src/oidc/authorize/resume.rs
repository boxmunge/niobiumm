//! `GET /r/<realm>/authorize/continue` (spec §7): the pending authorization after a ceremony.
//! The transaction is checked again against the configuration of the moment, a request that
//! needed a fresh ceremony takes only a session authenticated since it began, a request
//! with an app enrolment takes only a session whose user consumed it, and every final answer
//! drops the transaction cookie.
use super::issue::{self, Lost};
use super::params::registered;
use super::txn::{self, Pending};
use super::{
    ceremony_page, error, see_other, throttle, throttle_member, unavailable, ACCESS_DENIED,
};
use crate::http::state::AppState;
use crate::mw::request_id::ClientIp;
use crate::oidc::enrolment;
use crate::pages::msg::Msg;
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use nbm_store::enrolments;
use nbm_types::NbmError;

const ROUTE: &str = "/r/{realm}/authorize/continue";

/// No live transaction: it expired, was spent, or never existed.
pub(crate) const EXPIRED: Page = Page::Notice {
    status: StatusCode::BAD_REQUEST,
    marker: "authorize-expired",
    title: Msg::AuthorizeExpiredTitle,
    text: Msg::AuthorizeExpiredText,
};

/// The page's transaction (`?txn=`, from confirm mode) was replaced by a newer authorize in
/// another tab: the same message a sign-in finish gives. The newer transaction stands.
const REPLACED: Page = Page::Notice {
    status: StatusCode::CONFLICT,
    marker: "authorize-replaced",
    title: Msg::AuthorizeReplacedTitle,
    text: Msg::SignInReplaced,
};

async fn resume(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: PageCtx,
    RawQuery(query): RawQuery,
    ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = throttle(&state, &realm, &ctx, &ip) {
        return r;
    }
    let Some(open) = realm.open_authz(state.mac(), &headers) else {
        return clearing(&realm, respond(&EXPIRED, &ctx, &realm.logger));
    };
    let asked = form_urlencoded::parse(query.as_deref().unwrap_or("").as_bytes());
    if asked
        .filter(|(k, _)| k == "txn")
        .any(|(_, v)| v != open.id.as_str())
    {
        return respond(&REPLACED, &ctx, &realm.logger);
    }
    let Some(p) = Pending::from_data(&open.data) else {
        let e = internal("a sealed authorization transaction does not parse");
        return clearing(&realm, unavailable(&realm, &ctx, ROUTE, &e));
    };
    // A configuration change mid-flight never redirects to a URI the client no longer lists.
    let uri = Some(p.redirect_uri.as_str());
    if let Err(broken) = registered(&realm.config, Some(p.client), uri) {
        let page = respond(&Page::AuthorizeBroken(broken), &ctx, &realm.logger);
        return clearing(&realm, page);
    }
    let live = or_return!(session::current(&realm, &headers).await, |e| unavailable(
        &realm, &ctx, ROUTE, &e
    ));
    let Some(s) = live else {
        return match session::held_by_inactive(&realm, &headers).await {
            Ok(true) => denied(&realm, &ctx, &p, ACCESS_DENIED),
            // Signed out, a sign-up this browser never acted on is dropped, not returned to.
            Ok(false) => match enrolment::stray(&state, &realm, &headers).await {
                Ok(false) => back(&realm, &ctx, &p),
                Ok(true) => clearing(&realm, see_other(&realm, &ctx, ROUTE, "account", None)),
                Err(e) => unavailable(&realm, &ctx, ROUTE, &e),
            },
            Err(e) => unavailable(&realm, &ctx, ROUTE, &e),
        };
    };
    if p.needs_ceremony(open.created_at, s.auth_time, realm.clock.now()) {
        return back(&realm, &ctx, &p);
    }
    // An enrolment continues only for the user who consumed it, and reports how.
    let outcome = match p.enrolment {
        None => None,
        Some(id) => {
            let user = s.user_id;
            let read = realm
                .store
                .read(move |tx| enrolments::consumed_for(tx, &id, &user));
            match read.await {
                Ok(Some(o)) => Some(o),
                Ok(None) => return back(&realm, &ctx, &p),
                Err(e) => return unavailable(&realm, &ctx, ROUTE, &e),
            }
        }
    };
    if let Err(r) = throttle_member(&state, &realm, &ctx, s.user_id) {
        return r;
    }
    match issue::code(&realm, &s, &p, &s.amr, outcome).await {
        Ok(Ok(code)) => clearing(&realm, issue::success(&realm, &ctx, &p, &code)),
        Ok(Err(Lost::Ended)) => back(&realm, &ctx, &p),
        Ok(Err(Lost::Disabled)) => denied(&realm, &ctx, &p, ACCESS_DENIED),
        Err(e) => unavailable(&realm, &ctx, ROUTE, &e),
    }
}

/// `303` back to the page whose ceremony the transaction needs, keeping it.
fn back(realm: &RealmCtx, ctx: &PageCtx, p: &Pending) -> Response {
    see_other(realm, ctx, ROUTE, ceremony_page(p), None)
}

/// `access_denied` with `description` to the client, dropping the transaction: the user is
/// disabled (contract §4.3), or cancelled on the enrolment page.
pub(crate) fn denied(realm: &RealmCtx, ctx: &PageCtx, p: &Pending, description: &str) -> Response {
    let (to, state) = (&p.redirect_uri, p.state.as_deref());
    clearing(
        realm,
        error(realm, ctx, to, "access_denied", description, state),
    )
}

/// `resp` with the transaction cookie removed.
pub(crate) fn clearing(realm: &RealmCtx, mut resp: Response) -> Response {
    resp.headers_mut()
        .append(SET_COOKIE, txn::clear(&realm.slug));
    resp
}

pub(crate) fn internal(message: &str) -> NbmError {
    NbmError::internal(message, "report this as a bug")
}

/// The route's path is `crate::ceremony::AUTHZ_CONTINUE` under the realm.
pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/authorize/continue", get(resume))
}

#[cfg(test)]
#[path = "resume_tests.rs"]
mod tests;

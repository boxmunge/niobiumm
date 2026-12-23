//! `GET /r/<realm>/enrolment` and `POST /r/<realm>/enrolment/cancel` (contract §4.3). The page
//! reads only the authorization transaction: no transaction, or one without an enrolment, is
//! the expired notice; an enrolment that stopped being usable is the uniform refusal. A
//! browser with a live session is offered to continue as its member instead of signing in.
use super::{bound, live, refused, Bound};
use crate::ceremony::entry::Entry;
use crate::ceremony::{CLIENT_JS, CORE_MSGS};
use crate::cookies::{self, BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::oidc::authorize::params::registered;
use crate::oidc::authorize::resume::{clearing, EXPIRED};
use crate::oidc::authorize::{error, unavailable};
use crate::pages::{respond, CeremonyView, ContinueAs, EnrolmentView, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use nbm_store::members;
use nbm_types::{ErrorCode, NbmError};

const ROUTE: &str = "/r/{realm}/enrolment";
const CANCEL_ROUTE: &str = "/r/{realm}/enrolment/cancel";
const CANCELLED: &str = "The user cancelled the sign-up.";

/// The transaction with its enrolment, its redirect URI checked again against the current
/// configuration (never a redirect to a URI the client no longer lists), or the page that
/// answers instead.
fn pending(
    state: &AppState,
    realm: &RealmCtx,
    ctx: &PageCtx,
    headers: &HeaderMap,
    route: &'static str,
) -> Result<(Bound, String), Response> {
    let b = match bound(state, realm, headers) {
        Ok(Some(b)) => b,
        Ok(None) => return Err(respond(&EXPIRED, ctx, &realm.logger)),
        Err(e) => return Err(clearing(realm, unavailable(realm, ctx, route, &e))),
    };
    let uri = Some(b.pending.redirect_uri.as_str());
    match registered(&realm.config, Some(b.pending.client), uri) {
        Ok(_) => {}
        Err(broken) => {
            let page = respond(&Page::AuthorizeBroken(broken), ctx, &realm.logger);
            return Err(clearing(realm, page));
        }
    }
    // `registered` refuses an app client without a label, so one is always found here.
    let label = (realm.config.clients.iter())
        .find(|c| c.client_id == b.pending.client)
        .and_then(|c| c.label.as_ref());
    let Some(app) = label.map(ToString::to_string) else {
        let e = internal("a registered app client has no label");
        return Err(clearing(realm, unavailable(realm, ctx, route, &e)));
    };
    Ok((b, app))
}

async fn page(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: PageCtx,
    headers: HeaderMap,
) -> Response {
    let (b, app) = match pending(&state, &realm, &ctx, &headers, ROUTE) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let p = &b.pending;
    let e = match live(&realm, p.client, b.enrolment).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            let to = &p.redirect_uri;
            return clearing(&realm, refused(&realm, &ctx, to, p.state.as_deref()));
        }
        Err(e) => return unavailable(&realm, &ctx, ROUTE, &e),
    };
    let entry = match Entry::open(
        &state,
        &realm,
        &headers,
        ROUTE,
        "enrolment_page_unavailable",
        &ctx,
    ) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let member = match signed_in(&state, &realm, &headers).await {
        Ok(m) => m,
        Err(e) => return unavailable(&realm, &ctx, ROUTE, &e),
    };
    let view = EnrolmentView {
        ceremony: CeremonyView {
            start_token: entry.start.clone(),
            finish_token: entry.finish.clone(),
            txn: Some(b.open.id),
            script: Some(CLIENT_JS),
            script_msgs: CORE_MSGS,
            confirm: None,
        },
        name: e.name_hint.unwrap_or_default(),
        app,
        member,
    };
    entry.seal(respond(&Page::Enrolment(view), &ctx, &realm.logger))
}

/// With a live session, the member the page offers to continue as, with the "Continue as"
/// form token bound to the session cookie; `None` without one.
async fn signed_in(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
) -> Result<Option<ContinueAs>, NbmError> {
    let Some(s) = session::current(realm, headers).await? else {
        return Ok(None);
    };
    let user = s.user_id;
    let facts = realm
        .store
        .read(move |tx| members::user_facts(tx, &user))
        .await?
        .ok_or_else(|| internal("a live session's member does not exist"))?;
    let bound = BoundCookie::new(&s.cookie)?;
    let (purpose, now) = (FormPurpose::Enrolment, realm.clock.now());
    let token = FormToken::issue(state.mac(), purpose, &realm.realm_id, bound, now);
    Ok(Some(ContinueAs {
        name: facts.display_name,
        token,
    }))
}

fn internal(message: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, "report this as a bug")
}

/// The transaction id a cancel form posts (`txn=`), urlencoded; `None` unless exactly one.
fn posted_txn(body: &[u8]) -> Option<String> {
    let mut all = form_urlencoded::parse(body).filter(|(k, _)| k == "txn");
    match (all.next(), all.next()) {
        (Some((_, v)), None) => Some(v.into_owned()),
        _ => None,
    }
}

/// Cancel, a `POST` from the enrolment page with its `Origin` and the transaction's id: back
/// to the app with `access_denied`. A request from elsewhere, or naming another transaction,
/// is refused with `403` and changes nothing. The enrolment stays live, so the app can send
/// the user back.
async fn cancel(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: PageCtx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (b, _) = match pending(&state, &realm, &ctx, &headers, CANCEL_ROUTE) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let same_txn = posted_txn(&body).is_some_and(|t| t == b.open.id);
    if !cookies::origin_matches(&headers, &realm.host) || !same_txn {
        return respond(&Page::Error(StatusCode::FORBIDDEN), &ctx, &realm.logger);
    }
    let p = &b.pending;
    let state = p.state.as_deref();
    let resp = error(
        &realm,
        &ctx,
        &p.redirect_uri,
        "access_denied",
        CANCELLED,
        state,
    );
    clearing(&realm, resp)
}

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/enrolment", get(page))
        .route("/enrolment/cancel", post(cancel))
}

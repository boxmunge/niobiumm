//! `POST /r/<realm>/enrolment/start|finish`: the new-member path. The invite ceremony
//! (`RegisterInvite`) for the enrolment the authorization transaction names, keyed from the
//! transaction the page carries and never from a token. The finish consumes the enrolment,
//! creates the member, grants `invite.roles ∩ the client's current enrolment.roles ∩ active`
//! (never realm admin) and opens a session, in one transaction; then the pending
//! authorization continues. Every refusal is one uniform `enrolment_invalid`.
use super::{bound, grantable, live};
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::invite::{self, Registration};
use crate::ceremony::redeem::{self, Asked, Redeems};
use crate::ceremony::{engine, AUTHZ_CONTINUE};
use crate::cookies::FormPurpose;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::oidc::authorize::txn::Pending;
use crate::rate::{self, Decision, FailureBucket, Levels, RateKey};
use crate::rate_browser::BrowserKey;
use crate::realm_ctx::RealmCtx;
use crate::session::cookie;
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use nbm_store::ceremonies::CeremonyKind;
use nbm_store::enrolments::LiveEnrolment;
use nbm_types::{NbmError, RoleName};
use serde::Deserialize;
use serde_json::json;
use webauthn_rs_proto::RegisterPublicKeyCredential;

const START_ROUTE: &str = "/r/{realm}/enrolment/start";
const FINISH_ROUTE: &str = "/r/{realm}/enrolment/finish";

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/enrolment/start", post(start))
        .route("/enrolment/finish", post(finish))
}

/// The one answer to every enrolment the page can't complete.
pub(super) fn uniform() -> Response {
    ApiError::of(PageCode::EnrolmentInvalid).into_response(StatusCode::BAD_REQUEST)
}

/// Counts the failure against the browser and its address, then answers the uniform refusal;
/// `429` without counting when either is already over its limit.
async fn refuse(
    realm: &RealmCtx,
    rid: &RequestId,
    route: &'static str,
    l: &Levels<'_>,
) -> Response {
    match rate::fail_levels(realm, l).await {
        Ok(Decision::Allowed) => uniform(),
        Ok(Decision::Throttled { retry_after }) => api::throttled(retry_after),
        Err(e) => engine::unavailable(realm, route, rid, &e),
    }
}

/// The pending authorization and its live enrolment, when the page's transaction `txn` is
/// still the browser's and names one.
async fn target(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
    txn: &str,
) -> Result<Option<(Pending, LiveEnrolment)>, NbmError> {
    let Some(b) = bound(state, realm, headers)?.filter(|b| b.open.id == txn) else {
        return Ok(None);
    };
    let found = live(realm, b.pending.client, b.enrolment).await?;
    Ok(found.map(|e| (b.pending, e)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartReq {
    form_token: String,
    txn: String,
}

/// A start on the enrolment page, checked: its form token, the browser's failure budget and
/// the live enrolment its transaction names. The address's failures refuse only a start whose
/// transaction names no live enrolment, so others failing behind the same address never lock
/// out a sign-up. Returns that enrolment and the hash of the pre-session cookie the ceremony
/// is bound to.
pub(super) async fn opened(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    headers: &HeaderMap,
    body: &JsonBody,
    route: &'static str,
) -> Result<(LiveEnrolment, [u8; 32]), Response> {
    let req: StartReq = api::parse(&body.0)?;
    let form = FormPurpose::CeremonyStart;
    let pre = cookie::pre_value(headers);
    let pre = api::guard(state.mac(), realm, headers, form, pre, &req.form_token)?;
    let (ip_key, browser_key) = (RateKey::Ip(ip.rate_key()), BrowserKey(cookie::hash(pre)));
    let levels = Levels {
        ip: (FailureBucket::InviteInvalidIp, &ip_key),
        browser: &browser_key,
    };
    let now = realm.clock.now();
    if let Decision::Throttled { retry_after } =
        (realm.browser_failures).check(&realm.realm_id, &browser_key, now)
    {
        return Err(api::throttled(retry_after));
    }
    match target(state, realm, headers, &req.txn).await {
        Ok(Some((_, e))) => Ok((e, cookie::hash(pre))),
        Ok(None) => Err(refuse(realm, rid, route, &levels).await),
        Err(e) => Err(engine::unavailable(realm, route, rid, &e)),
    }
}

async fn start(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let (e, bound) = match opened(&state, &realm, &ip, &rid, &headers, &body, START_ROUTE).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let reg = Registration {
        invite_id: e.invite_id,
        name_hint: e.name_hint,
        existing: None,
    };
    match invite::begin(&state, &realm, &ip, &rid, START_ROUTE, bound, reg).await {
        Ok(r) | Err(r) => r,
    }
}

/// A finish on the enrolment page, its form token already checked and its ceremony bound to
/// `bound`: the pending authorization, its live enrolment and the roles the client may grant
/// now. A transaction that is gone or replaced, or an enrolment no longer usable, is refused
/// before the ceremony, so the enrolment is never consumed without the authorization it
/// completes, and counted as a failure only while the browser and its address are under their
/// limits; the finish checks it all again inside its transaction.
pub(super) async fn claimable(
    state: &AppState,
    realm: &RealmCtx,
    (ip, rid): (&ClientIp, &RequestId),
    headers: &HeaderMap,
    bound: [u8; 32],
    txn: &str,
    route: &'static str,
) -> Result<(Pending, LiveEnrolment, Vec<RoleName>), Response> {
    let (ip_key, browser_key) = (RateKey::Ip(ip.rate_key()), BrowserKey(bound));
    let levels = Levels {
        ip: (FailureBucket::CeremonyFinishIp, &ip_key),
        browser: &browser_key,
    };
    let (p, e) = match target(state, realm, headers, txn).await {
        Ok(Some(v)) => v,
        Ok(None) => return Err(refuse(realm, rid, route, &levels).await),
        Err(e) => return Err(engine::unavailable(realm, route, rid, &e)),
    };
    match grantable(&realm.config, p.client) {
        Some(g) => Ok((p, e, g)),
        None => Err(refuse(realm, rid, route, &levels).await),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishReq {
    form_token: String,
    ceremony: String,
    credential: RegisterPublicKeyCredential,
    display_name: String,
    txn: String,
}

async fn finish(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: FinishReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let form = FormPurpose::CeremonyFinish;
    let pre = cookie::pre_value(&headers);
    let pre = match api::guard(state.mac(), &realm, &headers, form, pre, &req.form_token) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let name = match invite::checked(&req.display_name, &req.credential) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let bound = cookie::hash(pre);
    let route = FINISH_ROUTE;
    let found = claimable(
        &state,
        &realm,
        (&ip, &rid),
        &headers,
        bound,
        &req.txn,
        route,
    )
    .await;
    let (p, e, grantable) = match found {
        Ok(v) => v,
        Err(r) => return r,
    };
    let asked = Asked {
        redeems: Redeems::Enrolment {
            invite: e.invite_id,
            client: p.client,
            grantable,
        },
        credential: req.credential,
        name,
        route: FINISH_ROUTE,
    };
    let plan = match redeem::plan(&realm, &headers, &rid, &ip, asked).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (cookie_value, absolute) = (plan.fresh.cookie.clone(), plan.fresh.absolute);
    let done = engine::finish(
        &realm,
        &ip,
        &rid,
        FINISH_ROUTE,
        CeremonyKind::RegisterInvite,
        &req.ceremony,
        bound,
        move |tx, row| redeem::run(tx, row, plan),
    )
    .await;
    match done {
        Ok(Ok(())) => {
            let next = format!("/r/{}/{AUTHZ_CONTINUE}?txn={}", realm.slug, req.txn);
            let mut resp = api::ok(&json!({ "next": next }));
            resp.headers_mut().append(
                SET_COOKIE,
                cookie::set_session(&cookie_value, &realm.slug, absolute),
            );
            resp
        }
        Ok(Err(_)) => uniform(),
        Err(r) => r,
    }
}

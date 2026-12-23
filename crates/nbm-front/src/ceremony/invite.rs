//! The invite page and its two endpoints (spec §5.1). The page carries no invite data: its
//! script reads the token from the URL fragment and posts it. A start that finds no live invite
//! and a finish that fails for any reason both answer one uniform `invite_invalid`.
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::engine::{self, StartError};
use crate::ceremony::entry::Entry;
use crate::ceremony::{redeem, rp};
use crate::ceremony::{CLIENT_JS, INVITE_MSGS};
use crate::cookies::FormPurpose;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::pages::{respond, CeremonyView, Page, PageCtx};
use crate::rate::{self, Decision, FailureBucket, Levels, RateKey};
use crate::rate_browser::BrowserKey;
use crate::realm_ctx::RealmCtx;
use crate::session::cookie;
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::ceremonies::CeremonyKind;
use nbm_store::{enrol, members, StoreError};
use nbm_types::{canonical_json, text_rule, InviteId, NbmError, UserId};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::Uuid;
use webauthn_rs_proto::RegisterPublicKeyCredential;

const START_ROUTE: &str = "/r/{realm}/invite/start";
const FINISH_ROUTE: &str = "/r/{realm}/invite/finish";
/// A token is `nbmiv_` and 43 base64url characters.
const TOKEN_PREFIX: &str = "nbmiv_";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/invite", get(page))
        .route("/invite/start", post(start))
        .route("/invite/finish", post(finish))
}

/// The one answer to every invite that can't be redeemed.
fn uniform() -> Response {
    ApiError::of(PageCode::InviteInvalid).into_response(StatusCode::BAD_REQUEST)
}

/// The SHA-256 of a well-formed token's text; `None` for any other shape.
fn token_hash(token: &str) -> Option<[u8; 32]> {
    let body = token.strip_prefix(TOKEN_PREFIX)?;
    cookie::well_formed(body).then(|| Sha256::digest(token.as_bytes()).into())
}

async fn page(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: PageCtx,
    headers: HeaderMap,
) -> Response {
    let entry = match Entry::open(
        &state,
        &realm,
        &headers,
        "/r/{realm}/invite",
        "invite_page_unavailable",
        &ctx,
    ) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let view = CeremonyView {
        start_token: entry.start.clone(),
        finish_token: entry.finish.clone(),
        txn: None,
        script: Some(CLIENT_JS),
        script_msgs: INVITE_MSGS,
        confirm: None,
    };
    entry.seal(respond(&Page::Invite(view), &ctx, &realm.logger))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartReq {
    form_token: String,
    token: String,
}

/// Counts the failure against the browser and its address, then answers the uniform refusal.
async fn refuse(realm: &RealmCtx, rid: &RequestId, levels: &Levels<'_>) -> Response {
    match rate::record_levels(realm, levels).await {
        Ok(_) => uniform(),
        Err(e) => engine::unavailable(realm, START_ROUTE, rid, &e),
    }
}

/// Who a registration is for: the invite or enrolment it redeems, the name it pre-fills, and
/// for a reinvite the member it re-enrols (their id, user handle and display name).
pub(crate) struct Registration {
    pub invite_id: InviteId,
    pub name_hint: Option<String>,
    pub existing: Option<(UserId, [u8; 16], String)>,
}

/// The registration for the live invite behind a hash.
fn lookup(
    tx: &rusqlite::Transaction,
    hash: &[u8; 32],
    now: i64,
) -> Result<Option<Registration>, StoreError> {
    let Some(invite) = enrol::live_invite(tx, hash, now)? else {
        return Ok(None);
    };
    let existing = match invite.for_user_id {
        None => None,
        Some(user) => {
            let handle = enrol::user_handle(tx, &user)?;
            let facts = members::user_facts(tx, &user)?;
            let (Some(h), Some(f)) = (handle, facts) else {
                return Err(StoreError::Tampered(
                    "a reinvite names a user who does not exist".into(),
                ));
            };
            Some((user, h, f.display_name))
        }
    };
    Ok(Some(Registration {
        invite_id: invite.invite_id,
        name_hint: invite.name_hint,
        existing,
    }))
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
    let req: StartReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let form = FormPurpose::CeremonyStart;
    let pre = cookie::pre_value(&headers);
    let pre = match api::guard(state.mac(), &realm, &headers, form, pre, &req.form_token) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (ip_key, browser_key) = (RateKey::Ip(ip.rate_key()), BrowserKey(cookie::hash(pre)));
    let levels = Levels {
        ip: (FailureBucket::InviteInvalidIp, &ip_key),
        browser: &browser_key,
    };
    let now = realm.clock.now();
    if let Decision::Throttled { retry_after } =
        (realm.browser_failures).check(&realm.realm_id, &browser_key, now)
    {
        return api::throttled(retry_after);
    }
    // A live invite is looked up before the address's failures are: those refuse only a
    // token that redeems nothing, so others failing behind the same address never lock out
    // a valid invite.
    let found = match token_hash(&req.token) {
        None => None,
        Some(hash) => match realm.store.read(move |tx| lookup(tx, &hash, now)).await {
            Ok(f) => f,
            Err(e) => return engine::unavailable(&realm, START_ROUTE, &rid, &e),
        },
    };
    let Some(who) = found else {
        return match rate::check_levels(&realm, &levels).await {
            Ok(Decision::Allowed) => refuse(&realm, &rid, &levels).await,
            Ok(Decision::Throttled { retry_after }) => api::throttled(retry_after),
            Err(e) => engine::unavailable(&realm, START_ROUTE, &rid, &e),
        };
    };
    let bound = cookie::hash(pre);
    match begin(&state, &realm, &ip, &rid, START_ROUTE, bound, who).await {
        Ok(r) | Err(r) => r,
    }
}

/// Starts the registration ceremony for `who`, bound to `bound`; `route` is the start
/// endpoint's template, for the log. A new member gets a fresh id and user handle.
///
/// # Errors
/// The `429` or `503` answer.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn begin(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    route: &'static str,
    bound: [u8; 32],
    who: Registration,
) -> Result<Response, Response> {
    let fail = |e: NbmError| engine::unavailable(realm, route, rid, &e);
    let (user, handle, existing) = match who.existing {
        Some((u, h, name)) => (u, h, Some(name)),
        None => (
            engine::random_ulid().map_err(fail)?,
            engine::random_bytes().map_err(fail)?,
            None,
        ),
    };
    let prefill = who.name_hint.or(existing).unwrap_or_default();
    let name = if prefill.is_empty() {
        realm.config.realm.display_name.clone()
    } else {
        prefill.clone()
    };
    let webauthn = rp::webauthn_for(&realm.config.realm).map_err(fail)?;
    let (mut ccr, reg) = webauthn
        .start_passkey_registration(Uuid::from_bytes(handle), &name, &name, None)
        .map_err(|e| fail(rp::internal(format!("cannot start a registration: {e}"))))?;
    rp::require_resident_key(&mut ccr).map_err(fail)?;
    let to_value = |v: Result<serde_json::Value, serde_json::Error>| {
        v.map_err(|e| {
            fail(rp::internal(format!(
                "cannot serialise a registration: {e}"
            )))
        })
    };
    let blob = canonical_json(&json!({
        "w": to_value(serde_json::to_value(&reg))?,
        "h": URL_SAFE_NO_PAD.encode(handle),
    }));
    let kind = CeremonyKind::RegisterInvite;
    let id = engine::start(
        state,
        realm,
        ip,
        kind,
        bound,
        Some(user),
        Some(who.invite_id),
        blob,
    )
    .await
    .map_err(|e| match e {
        StartError::Throttled(n) => api::throttled(n),
        StartError::TooLarge => fail(rp::internal("the registration state is too large".into())),
        StartError::Failed(e) => fail(e),
    })?;
    Ok(api::ok(&json!({
        "ceremony": id,
        "options": to_value(serde_json::to_value(&ccr))?,
        "display_name": prefill,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishReq {
    form_token: String,
    ceremony: String,
    credential: RegisterPublicKeyCredential,
    display_name: String,
}

/// The checks a registration finish makes before its ceremony lookup: the display name, and
/// the browser's report that the passkey is not discoverable. A request refused here is not a
/// finish attempt: the ceremony stays live and nothing is counted or stored, so the
/// person can correct and retry. Returns the name.
///
/// # Errors
/// The `400` answer.
pub(crate) fn checked(
    display_name: &str,
    credential: &RegisterPublicKeyCredential,
) -> Result<String, Response> {
    let name = text_rule(display_name, 1, 64, "display_name").map_err(|_| {
        ApiError::of(PageCode::NameInvalid)
            .at("display_name")
            .into_response(StatusCode::BAD_REQUEST)
    })?;
    let resident = credential.extensions.cred_props.as_ref().and_then(|c| c.rk);
    if resident == Some(false) {
        return Err(
            ApiError::of(PageCode::PasskeyNotResident).into_response(StatusCode::BAD_REQUEST)
        );
    }
    Ok(name)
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
    let name = match checked(&req.display_name, &req.credential) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let asked = redeem::Asked {
        redeems: redeem::Redeems::Invite,
        credential: req.credential,
        name,
        route: FINISH_ROUTE,
    };
    let plan = match redeem::plan(&realm, &headers, &rid, &ip, asked).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let (cookie_value, absolute) = (plan.fresh.cookie.clone(), plan.fresh.absolute);
    let bound = cookie::hash(pre);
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
            let mut resp = api::ok(&json!({"next": format!("/r/{}/account", realm.slug)}));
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

#[cfg(test)]
#[path = "invite_tests.rs"]
pub(crate) mod tests;

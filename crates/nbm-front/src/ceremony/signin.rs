//! Sign-in (spec §5.2): a discoverable-credential ceremony that needs no username. The page
//! carries a conditional-UI field and a button; the finish verifies the passkey, opens a
//! session and sends the browser on to the pending authorization, if any. Every failure
//! answers one uniform `passkey_failed`.
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::bound::{self, StartReq};
use crate::ceremony::engine::{self, Done, FailReason, Failure, StartError};
use crate::ceremony::entry::Entry;
use crate::ceremony::fresh::Fresh;
use crate::ceremony::rp::{self, tampered};
use crate::ceremony::{AUTHZ_CONTINUE, CLIENT_JS, CORE_MSGS};
use crate::cookies::{FormPurpose, TxnPayload};
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::log::{Level, Line, Logger};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::oidc::authorize::resume::clearing;
use crate::oidc::authorize::txn::Pending;
use crate::oidc::enrolment;
use crate::pages::{respond, CeremonyView, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::{self, cookie};
use crate::stage::Staged;
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use nbm_store::audit::AuditEntry;
use nbm_store::ceremonies::{CeremonyKind, TakenRow};
use nbm_store::credentials;
use nbm_store::members::{self, UserState};
use nbm_store::StoreError;
use nbm_types::{canonical_json, InviteId, NbmError, RealmSlug, UserId};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey, Webauthn, WebauthnError};
use webauthn_rs_proto::PublicKeyCredential;

const FINISH_ROUTE: &str = "/r/{realm}/sign-in/finish";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sign-in", get(page))
        .route("/sign-in/start", post(start))
        .route("/sign-in/finish", post(finish))
}

async fn page(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: PageCtx,
    headers: HeaderMap,
) -> Response {
    const ROUTE: &str = "/r/{realm}/sign-in";
    const EVENT: &str = "sign_in_page_unavailable";
    let open = realm.open_authz(state.mac(), &headers);
    let pending = open
        .as_ref()
        .and_then(|o| Pending::from_data(&o.data).map(|p| (o, p)));
    // A sign-up this browser never acted on is not carried on here (see `enrolment::stray`):
    // the page drops it, so its finish goes to the account page.
    let mut adopt = true;
    if let Some((txn, p)) = pending {
        let found = match confirm(&state, &realm, &headers, txn, &p).await {
            Ok(None) => enrolment::stray(&state, &realm, &headers).await.map(|s| {
                adopt = !s;
                None
            }),
            found => found,
        };
        match found {
            Ok(Some(view)) => return respond(&Page::SignIn(view), &ctx, &realm.logger),
            Ok(None) => {}
            Err(e) => {
                let line = Line::new(Level::Error, EVENT, e.message);
                realm.logger.emit(line.route(ROUTE).realm(&realm.slug));
                let page = Page::Error(StatusCode::SERVICE_UNAVAILABLE);
                return respond(&page, &ctx, &realm.logger);
            }
        }
    }
    let entry = or_return!(Entry::open(&state, &realm, &headers, ROUTE, EVENT, &ctx));
    let view = CeremonyView {
        start_token: entry.start.clone(),
        finish_token: entry.finish.clone(),
        txn: open.filter(|_| adopt).map(|p| p.id),
        script: Some(CLIENT_JS),
        script_msgs: CORE_MSGS,
        confirm: None,
    };
    let resp = entry.seal(respond(&Page::SignIn(view), &ctx, &realm.logger));
    if adopt {
        resp
    } else {
        clearing(&realm, resp)
    }
}

/// Confirm mode: a pending authorization that needs a fresh ceremony, in a browser that
/// holds a live session, keeps that session. The page runs the recent authentication, bound
/// to the session cookie, for the signed-in member, and continues transaction `txn` only;
/// `None` without a live session.
async fn confirm(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
    txn: &TxnPayload,
    p: &Pending,
) -> Result<Option<CeremonyView>, NbmError> {
    let Some(s) = session::current(realm, headers).await? else {
        return Ok(None);
    };
    // The signed-in member confirms when the request still needs a ceremony, by the rule
    // `continue` applies: it asked for a fresh one, or their session aged past its
    // `max_age` while it waited.
    if !p.needs_ceremony(txn.created_at, s.auth_time, realm.clock.now()) {
        return Ok(None);
    }
    let user = s.user_id;
    let facts = realm
        .store
        .read(move |tx| members::user_facts(tx, &user))
        .await?
        .ok_or_else(|| rp::internal("a live session's member does not exist".into()))?;
    let purposes = (FormPurpose::ReauthStart, FormPurpose::ReauthFinish);
    let (start_token, finish_token) = bound::tokens(state, realm, &s.cookie, purposes)?;
    Ok(Some(CeremonyView {
        start_token,
        finish_token,
        txn: Some(txn.id.clone()),
        script: Some(CLIENT_JS),
        script_msgs: CORE_MSGS,
        confirm: Some(facts.display_name),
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
    let req: StartReq = or_return!(api::parse(&body.0));
    let form = FormPurpose::CeremonyStart;
    let bound = or_return!(pre_bound(&state, &realm, &headers, form, &req.form_token));
    begin(
        &state,
        &realm,
        &ip,
        &rid,
        "/r/{realm}/sign-in/start",
        bound,
        None,
    )
    .await
}

/// The hash of the pre-session cookie that `token`, a form token for `form`, is bound to, once
/// [`api::guard`] accepts it: what a ceremony start or finish binds its ceremony to.
///
/// # Errors
/// The guard's refusal.
pub(crate) fn pre_bound(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
    form: FormPurpose,
    token: &str,
) -> Result<[u8; 32], Response> {
    let pre = cookie::pre_value(headers);
    api::guard(state.mac(), realm, headers, form, pre, token).map(cookie::hash)
}

/// Starts a discoverable sign-in bound to `bound` and answers its id and options; `route` is
/// the start's template, for the log. `invite` names the enrolment a claim's sign-in is for,
/// which the ceremony row records (the enrolment counts as acted on while it is live).
pub(crate) async fn begin(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    route: &'static str,
    bound: [u8; 32],
    invite: Option<InviteId>,
) -> Response {
    let fail = |e: NbmError| engine::unavailable(realm, route, rid, &e);
    let webauthn = or_return!(rp::webauthn_for(&realm.config.realm), fail);
    let (ccr, auth) = match webauthn.start_discoverable_authentication() {
        Ok(v) => v,
        Err(e) => return fail(rp::internal(format!("cannot start a sign-in: {e}"))),
    };
    let (Ok(options), Ok(held)) = (serde_json::to_value(&ccr), serde_json::to_value(&auth)) else {
        return fail(rp::internal("cannot serialise a sign-in".into()));
    };
    let blob = canonical_json(&json!({"w": held}));
    let kind = CeremonyKind::Authenticate;
    let started = engine::start(state, realm, ip, kind, bound, None, invite, blob);
    match started.await {
        Ok(id) => api::ok(&json!({"ceremony": id, "options": options})),
        Err(StartError::Throttled(n)) => api::throttled(n),
        Err(StartError::TooLarge) => fail(rp::internal("the sign-in state is too large".into())),
        Err(StartError::Failed(e)) => fail(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishReq {
    form_token: String,
    ceremony: String,
    credential: PublicKeyCredential,
    txn: Option<String>,
}

/// Everything a finish decides before its transaction opens.
pub(crate) struct Plan {
    webauthn: Webauthn,
    credential: PublicKeyCredential,
    fresh: Fresh,
    ending: crate::admin_busy::Ending,
    origin: engine::Origin,
    logger: Logger,
    slug: RealmSlug,
}

impl Plan {
    /// The plan for verifying `credential`. Returns it with the session cookie value it opens
    /// and that session's absolute lifetime.
    ///
    /// # Errors
    /// The relying party, the randomness or the session lookup failed.
    pub(crate) async fn gather(
        realm: &RealmCtx,
        headers: &HeaderMap,
        ip: &ClientIp,
        rid: &RequestId,
        credential: PublicKeyCredential,
    ) -> Result<(Self, String, i64), NbmError> {
        let webauthn = rp::webauthn_for(&realm.config.realm)?;
        let ending = crate::admin_busy::ending(realm)?;
        let fresh = Fresh::gather(realm, headers).await?;
        let (cookie_value, absolute) = (fresh.cookie.clone(), fresh.absolute);
        let plan = Self {
            webauthn,
            credential,
            fresh,
            ending,
            origin: engine::Origin::new(realm, ip, rid),
            logger: realm.logger.clone(),
            slug: realm.slug.clone(),
        };
        Ok((plan, cookie_value, absolute))
    }
}

/// What a finish adds once the member is verified and signed in, in the same transaction:
/// its journal events and audit records. `None` (only the enrolment claim answers it: the
/// enrolment is no longer live) refuses the whole finish, which is then undone like any failed
/// ceremony and recorded with reason `enrolment_gone`.
pub(crate) type Extra = (Vec<Staged>, Vec<AuditEntry>);

/// The finish effects: identify, verify, update the stored passkey, open the session, then
/// `then` for the signed-in member.
pub(crate) fn run(
    tx: &Transaction,
    row: TakenRow,
    p: Plan,
    then: impl FnOnce(&Transaction, &engine::Origin, UserId) -> Result<Option<Extra>, StoreError>,
) -> Result<Result<Done<()>, Failure>, StoreError> {
    let refuse = |reason, user_id| Ok(Err(Failure { reason, user_id }));
    let verify = |e: &WebauthnError| rp::verify_refusal(e, &p.logger, &p.slug, "signin_rejected");
    let unknown = FailReason::Verify("unknown_credential");
    let held: Value = serde_json::from_slice(&row.state)
        .map_err(|_| tampered("the ceremony state is not JSON"))?;
    let state: DiscoverableAuthentication = held
        .get("w")
        .and_then(|w| serde_json::from_value(w.clone()).ok())
        .ok_or_else(|| tampered("the ceremony state has no sign-in"))?;
    let (handle, cred_id) = match p
        .webauthn
        .identify_discoverable_authentication(&p.credential)
    {
        Ok(v) => v,
        Err(e) => return refuse(verify(&e), None),
    };
    let Some((user, user_state)) = credentials::user_by_handle(tx, handle.as_bytes())? else {
        return refuse(unknown, None);
    };
    // Before the signature check: a refusal that skipped it for an unknown member but ran it
    // for a disabled one would take measurably longer, and tell the two apart.
    if user_state != UserState::Active {
        return refuse(FailReason::UserInactive, Some(user));
    }
    // Read again under the write lock: no removal can open before this commits.
    if p.ending.reread()?.member(&user, "sign-in") {
        return refuse(FailReason::RemovalPending, Some(user));
    }
    let Some(stored) = credentials::for_user(tx, &user, cred_id)? else {
        return refuse(unknown, Some(user));
    };
    let mut passkey: Passkey = serde_json::from_slice(&stored.passkey)
        .map_err(|_| tampered("a stored passkey does not parse"))?;
    let result =
        match p
            .webauthn
            .finish_discoverable_authentication_v2(&p.credential, state, &passkey)
        {
            Ok(r) => r,
            Err(WebauthnError::CredentialPossibleCompromise) => {
                return refuse(
                    FailReason::CounterRegression { row: stored.row },
                    Some(user),
                )
            }
            Err(e) => return refuse(verify(&e), Some(user)),
        };
    passkey.update_credential(&result);
    let now = p.origin.at;
    let bytes =
        serde_json::to_vec(&passkey).map_err(|_| tampered("a passkey does not serialise"))?;
    credentials::record_use(
        tx,
        stored.row,
        &bytes,
        result.counter(),
        result.backup_state(),
        now,
    )?;
    let (ended, mut audit) =
        p.fresh
            .open(tx, &p.origin, user, stored.row, stored.backup_eligible)?;
    audit.push(p.origin.entry("signin.succeeded", Some(user), json!({})));
    let Some((events, more)) = then(tx, &p.origin, user)? else {
        return refuse(FailReason::EnrolmentGone, Some(user));
    };
    audit.extend(more);
    Ok(Ok(Done {
        value: (),
        events: ended.into_iter().chain(events).collect(),
        audit,
    }))
}

/// Where a finished sign-in goes: the pending authorization the page was opened for, or the
/// account page. A transaction the page had but the cookie no longer holds, or holds under
/// another id, is answered with its own message; the session stands either way. A sign-up
/// the browser never acted on goes to the account page too, and is dropped.
async fn outcome(
    (realm, state, rid): (&RealmCtx, &AppState, &RequestId),
    headers: &HeaderMap,
    txn: Option<&str>,
) -> Response {
    let slug = &realm.slug;
    let refusal = |code| ApiError::of(code).into_response(StatusCode::CONFLICT);
    let account = || api::ok(&json!({"next": format!("/r/{slug}/account")}));
    match (txn, realm.open_authz(state.mac(), headers)) {
        (None, _) => account(),
        (Some(t), Some(open)) if open.id == t => {
            match enrolment::stray(state, realm, headers).await {
                Ok(false) => api::ok(&json!({"next": format!("/r/{slug}/{AUTHZ_CONTINUE}")})),
                Ok(true) => clearing(realm, account()),
                Err(e) => engine::unavailable(realm, FINISH_ROUTE, rid, &e),
            }
        }
        (Some(_), Some(_)) => refusal(PageCode::SigninReplaced),
        (Some(_), None) => refusal(PageCode::SigninStale),
    }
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
    let req: FinishReq = or_return!(api::parse(&body.0));
    let form = FormPurpose::CeremonyFinish;
    let bound = or_return!(pre_bound(&state, &realm, &headers, form, &req.form_token));
    let (plan, cookie_value, absolute) =
        match Plan::gather(&realm, &headers, &ip, &rid, req.credential).await {
            Ok(v) => v,
            Err(e) => return engine::unavailable(&realm, FINISH_ROUTE, &rid, &e),
        };
    let done = engine::finish(
        &realm,
        &ip,
        &rid,
        FINISH_ROUTE,
        CeremonyKind::Authenticate,
        &req.ceremony,
        bound,
        move |tx, row| run(tx, row, plan, |_, _, _| Ok(Some((vec![], vec![])))),
    )
    .await;
    match done {
        Ok(Ok(())) => {
            let resp = outcome((&realm, &state, &rid), &headers, req.txn.as_deref()).await;
            with_session(resp, &realm, &cookie_value, absolute)
        }
        Ok(Err(_)) => rp::passkey_failed(&realm),
        Err(r) => r,
    }
}

/// `resp` setting the session cookie a finish opened.
pub(crate) fn with_session(
    mut resp: Response,
    realm: &RealmCtx,
    cookie_value: &str,
    absolute: i64,
) -> Response {
    resp.headers_mut().append(
        SET_COOKIE,
        cookie::set_session(cookie_value, &realm.slug, absolute),
    );
    resp
}

#[cfg(test)]
#[path = "signin_tests.rs"]
mod tests;

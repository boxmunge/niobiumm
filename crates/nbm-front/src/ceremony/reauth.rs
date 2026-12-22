//! Recent authentication (spec §5.3): the signed-in member proves again, with one of their
//! own passkeys, that they are there. The ceremony asks for exactly their passkeys; a finish
//! moves the session's `auth_time`. Every refusal answers one uniform `passkey_failed`.
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::bound::{self, StartReq};
use crate::ceremony::engine::{self, Done, FailReason, Failure, StartError};
use crate::ceremony::rp::{self, tampered};
use crate::cookies::FormPurpose;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::log::{Level, Line, Logger};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::session::{self, SessionCtx};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use nbm_store::ceremonies::{CeremonyKind, TakenRow};
use nbm_store::{credentials, members, sessions, StoreError};
use nbm_types::{canonical_json, NbmError, RealmSlug};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey, Webauthn, WebauthnError};
use webauthn_rs_proto::{AllowCredentials, PublicKeyCredential};

const START_ROUTE: &str = "/r/{realm}/account/reauth/start";
const FINISH_ROUTE: &str = "/r/{realm}/account/reauth/finish";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account/reauth/start", post(start))
        .route("/account/reauth/finish", post(finish))
}

#[allow(clippy::too_many_arguments)]
async fn start(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: StartReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let bound = match bound::guard_start(
        &state,
        &realm,
        &headers,
        &ctx,
        FormPurpose::ReauthStart,
        &req.form_token,
    ) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let fail = |e: NbmError| engine::unavailable(&realm, START_ROUTE, &rid, &e);
    let user = ctx.user_id;
    let ids = match realm
        .store
        .read(move |tx| members::credential_ids(tx, &user))
        .await
    {
        Ok(ids) => ids,
        Err(e) => return fail(e),
    };
    let webauthn = match rp::webauthn_for(&realm.config.realm) {
        Ok(w) => w,
        Err(e) => return fail(e),
    };
    let (mut rcr, auth) = match webauthn.start_discoverable_authentication() {
        Ok(v) => v,
        Err(e) => {
            return fail(rp::internal(format!(
                "cannot start a reauthentication: {e}"
            )))
        }
    };
    // Not conditional UI, and only this member's passkeys.
    rcr.mediation = None;
    rcr.public_key.allow_credentials = ids
        .into_iter()
        .map(|id| AllowCredentials {
            type_: "public-key".into(),
            id,
            transports: None,
        })
        .collect();
    let (Ok(options), Ok(held)) = (serde_json::to_value(&rcr), serde_json::to_value(&auth)) else {
        return fail(rp::internal("cannot serialise a reauthentication".into()));
    };
    let blob = canonical_json(&json!({"w": held}));
    let kind = CeremonyKind::Reauthenticate;
    let started = engine::start(&state, &realm, &ip, kind, bound, Some(user), None, blob).await;
    match started {
        Ok(id) => api::ok(&json!({"ceremony": id, "options": options})),
        Err(StartError::Throttled(n)) => api::throttled(n),
        Err(StartError::TooLarge) => {
            let msg = "a reauthentication could not start: its state is too large";
            realm.logger.emit(
                Line::new(Level::Warn, "reauth_start_too_large", msg)
                    .route(START_ROUTE)
                    .realm(&realm.slug)
                    .request_id(rid.0),
            );
            ApiError::of(PageCode::TooManyPasskeys).into_response(StatusCode::CONFLICT)
        }
        Err(StartError::Failed(e)) => fail(e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishReq {
    form_token: String,
    ceremony: String,
    credential: PublicKeyCredential,
}

struct Plan {
    webauthn: Webauthn,
    credential: PublicKeyCredential,
    session: [u8; 32],
    epoch: Option<i64>,
    origin: engine::Origin,
    logger: Logger,
    slug: RealmSlug,
}

/// The finish effects: the answer is the session user's own passkey, verifies, and the session
/// they are in still stands; then its `auth_time` and `amr` move to this ceremony's.
fn run(tx: &Transaction, row: TakenRow, p: Plan) -> Result<Result<Done<i64>, Failure>, StoreError> {
    let Some(user) = row.user_id else {
        return Err(tampered("a reauthentication has no user"));
    };
    let refuse = |reason| {
        Ok(Err(Failure {
            reason,
            user_id: Some(user),
        }))
    };
    let held: Value = serde_json::from_slice(&row.state)
        .map_err(|_| tampered("the ceremony state is not JSON"))?;
    let state: DiscoverableAuthentication = held
        .get("w")
        .and_then(|w| serde_json::from_value(w.clone()).ok())
        .ok_or_else(|| tampered("the ceremony state has no reauthentication"))?;
    let verify = |e: &WebauthnError| rp::verify_refusal(e, &p.logger, &p.slug, "reauth_rejected");
    let wrong = FailReason::Verify("wrong_user");
    let (handle, cred_id) = match p
        .webauthn
        .identify_discoverable_authentication(&p.credential)
    {
        Ok(v) => v,
        Err(e) => return refuse(verify(&e)),
    };
    match credentials::user_by_handle(tx, handle.as_bytes())? {
        Some((who, _)) if who == user => {}
        _ => return refuse(wrong),
    }
    let Some(stored) = credentials::for_user(tx, &user, cred_id)? else {
        return refuse(wrong);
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
                return refuse(FailReason::CounterRegression { row: stored.row })
            }
            Err(e) => return refuse(verify(&e)),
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
    if let Some(reason) = bound::still_signed_in(tx, &p.session, p.epoch, now, &user)? {
        return refuse(reason);
    }
    let amr = sessions::amr_for(stored.backup_eligible);
    sessions::set_auth_time(tx, &p.session, now, amr)?;
    Ok(Ok(Done {
        value: now,
        events: Vec::new(),
        audit: vec![p
            .origin
            .entry("signin.succeeded", Some(user), json!({"reauth": true}))],
    }))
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
    let session = match bound::guard_finish(
        &state,
        &realm,
        &headers,
        FormPurpose::ReauthFinish,
        &req.form_token,
    ) {
        Ok(h) => h,
        Err(r) => return r,
    };
    let webauthn = match rp::webauthn_for(&realm.config.realm) {
        Ok(w) => w,
        Err(e) => return engine::unavailable(&realm, FINISH_ROUTE, &rid, &e),
    };
    let plan = Plan {
        webauthn,
        credential: req.credential,
        session,
        epoch: realm.restore_epoch,
        origin: engine::Origin::new(&realm, &ip, &rid),
        logger: realm.logger.clone(),
        slug: realm.slug.clone(),
    };
    let done = engine::finish(
        &realm,
        &ip,
        &rid,
        FINISH_ROUTE,
        CeremonyKind::Reauthenticate,
        &req.ceremony,
        session,
        move |tx, row| run(tx, row, plan),
    )
    .await;
    match done {
        Ok(Ok(at)) => api::ok(&json!({"ok": true, "recent_until": session::recent_until(at)})),
        Ok(Err(_)) => rp::passkey_failed(&realm),
        Err(r) => r,
    }
}

#[cfg(test)]
#[path = "reauth_tests.rs"]
pub(crate) mod tests;

//! Adding a passkey to a signed-in account (spec §5.3). The start needs a recent
//! authentication and counts towards the member's passkey changes (spec §13); the finish checks that the session it was started in still stands, stores
//! the passkey and journals it. Every refusal that consumed the ceremony answers one uniform
//! `passkey_failed`.
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::bound::{self, StartReq};
use crate::ceremony::engine::{self, Done, FailReason, Failure, StartError};
use crate::ceremony::redeem::backup_flags;
use crate::ceremony::rp::{self, tampered};
use crate::cookies::FormPurpose;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::rate::{Decision, RateKey, PASSKEY_CHANGES};
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use crate::stage::{ClaimedActor, CredentialId, FrontEvent, Staged};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::ceremonies::{CeremonyKind, TakenRow};
use nbm_store::credentials::{self, NewCredential};
use nbm_store::{enrol, members, StoreError};
use nbm_types::{canonical_json, NbmError, UserId};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use webauthn_rs::prelude::{PasskeyRegistration, Uuid, Webauthn};
use webauthn_rs_proto::RegisterPublicKeyCredential;

const START_ROUTE: &str = "/r/{realm}/account/passkeys/add/start";
const FINISH_ROUTE: &str = "/r/{realm}/account/passkeys/add/finish";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account/passkeys/add/start", post(start))
        .route("/account/passkeys/add/finish", post(finish))
}

/// What a start needs of the member: their handle, name and the passkeys to exclude.
type Held = (Option<[u8; 16]>, Option<String>, Vec<Vec<u8>>);

fn load(tx: &Transaction, user: &UserId) -> Result<Held, StoreError> {
    let handle = enrol::user_handle(tx, user)?;
    let name = members::user_facts(tx, user)?.map(|f| f.display_name);
    Ok((handle, name, members::credential_ids(tx, user)?))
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
        FormPurpose::AddStart,
        &req.form_token,
    ) {
        Ok(h) => h,
        Err(r) => return r,
    };
    if !ctx.recent(realm.clock.now()) {
        return bound::reauth_required();
    }
    let user = ctx.user_id;
    if let Decision::Throttled { retry_after } = state.volume().passkey_changes.allow(
        &realm.realm_id,
        &RateKey::User(user),
        realm.clock.now(),
        PASSKEY_CHANGES,
    ) {
        return api::throttled(retry_after);
    }
    let fail = |e: NbmError| engine::unavailable(&realm, START_ROUTE, &rid, &e);
    let held = match realm.store.read(move |tx| load(tx, &user)).await {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    let (Some(handle), Some(name), exclude) = held else {
        return fail(rp::internal("a signed-in member has no record".into()));
    };
    let webauthn = match rp::webauthn_for(&realm.config.realm) {
        Ok(w) => w,
        Err(e) => return fail(e),
    };
    let (mut ccr, reg) = match webauthn.start_passkey_registration(
        Uuid::from_bytes(handle),
        &name,
        &name,
        Some(exclude),
    ) {
        Ok(v) => v,
        Err(e) => return fail(rp::internal(format!("cannot start a registration: {e}"))),
    };
    if let Err(e) = rp::require_resident_key(&mut ccr) {
        return fail(e);
    }
    let (Ok(options), Ok(held)) = (serde_json::to_value(&ccr), serde_json::to_value(&reg)) else {
        return fail(rp::internal("cannot serialise a registration".into()));
    };
    let blob = canonical_json(&json!({"w": held}));
    let kind = CeremonyKind::RegisterAdd;
    let started = engine::start(&state, &realm, &ip, kind, bound, Some(user), None, blob).await;
    match started {
        Ok(id) => api::ok(&json!({"ceremony": id, "options": options})),
        Err(StartError::Throttled(n)) => api::throttled(n),
        Err(StartError::TooLarge) => {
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
    credential: RegisterPublicKeyCredential,
}

/// Everything a finish decides before its transaction opens.
struct Plan {
    webauthn: Webauthn,
    credential: RegisterPublicKeyCredential,
    session: [u8; 32],
    epoch: Option<i64>,
    now: i64,
    origin: engine::Origin,
}

fn registration(blob: &[u8]) -> Result<PasskeyRegistration, StoreError> {
    let v: Value =
        serde_json::from_slice(blob).map_err(|_| tampered("the ceremony state is not JSON"))?;
    v.get("w")
        .and_then(|w| serde_json::from_value(w.clone()).ok())
        .ok_or_else(|| tampered("the ceremony state has no registration"))
}

/// The finish effects: the session and user still stand, the passkey verifies and is stored.
fn run(tx: &Transaction, row: TakenRow, p: Plan) -> Result<Result<Done<()>, Failure>, StoreError> {
    let Some(user) = row.user_id else {
        return Err(tampered("an add ceremony has no user"));
    };
    let reg = registration(&row.state)?;
    let fail = |reason| {
        Ok(Err(Failure {
            reason,
            user_id: Some(user),
        }))
    };
    if let Some(reason) = bound::still_signed_in(tx, &p.session, p.epoch, p.now, &user)? {
        return fail(reason);
    }
    let passkey = match p.webauthn.finish_passkey_registration(&p.credential, &reg) {
        Ok(k) => k,
        Err(e) => return fail(FailReason::Verify(rp::registration_failure(&e))),
    };
    let (backup_eligible, backup_state) = backup_flags(&passkey)?;
    let before = members::user_facts(tx, &user)?
        .ok_or_else(|| tampered("a signed-in member has no record"))?
        .passkeys;
    let cred_id: Vec<u8> = passkey.cred_id().to_vec();
    let name = rp::default_passkey_name(before.saturating_add(1))?;
    let new = NewCredential {
        user_id: user,
        credential_id: cred_id.clone(),
        passkey: serde_json::to_vec(&passkey)
            .map_err(|_| tampered("a passkey does not serialise"))?,
        name: name.clone(),
        backup_eligible,
        backup_state,
        now: p.now,
    };
    if credentials::insert(tx, &new)?.is_none() {
        return fail(FailReason::Duplicate);
    }
    let credential_id = CredentialId::parse(&URL_SAFE_NO_PAD.encode(&cred_id))
        .map_err(|_| tampered("a credential id is out of bounds"))?;
    Ok(Ok(Done {
        value: (),
        events: vec![Staged {
            event: FrontEvent::CredentialAdded {
                user_id: user,
                credential_id,
            },
            actor: ClaimedActor::User(user),
        }],
        audit: vec![p
            .origin
            .entry("credential.added", Some(user), json!({"name": name}))],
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
        FormPurpose::AddFinish,
        &req.form_token,
    ) {
        Ok(h) => h,
        Err(r) => return r,
    };
    // A browser that reports the passkey is not discoverable is refused before the ceremony is
    // looked up: it is not a finish attempt, so the ceremony stays live and nothing is counted.
    let resident = req
        .credential
        .extensions
        .cred_props
        .as_ref()
        .and_then(|c| c.rk);
    if resident == Some(false) {
        return ApiError::of(PageCode::PasskeyNotResident).into_response(StatusCode::BAD_REQUEST);
    }
    let webauthn = match rp::webauthn_for(&realm.config.realm) {
        Ok(w) => w,
        Err(e) => return engine::unavailable(&realm, FINISH_ROUTE, &rid, &e),
    };
    let origin = engine::Origin::new(&realm, &ip, &rid);
    let plan = Plan {
        webauthn,
        credential: req.credential,
        session,
        epoch: realm.restore_epoch,
        now: origin.at,
        origin,
    };
    let done = engine::finish(
        &realm,
        &ip,
        &rid,
        FINISH_ROUTE,
        CeremonyKind::RegisterAdd,
        &req.ceremony,
        session,
        move |tx, row| run(tx, row, plan),
    )
    .await;
    match done {
        Ok(Ok(())) => api::ok(&json!({"next": format!("/r/{}/account", realm.slug)})),
        Ok(Err(_)) => rp::passkey_failed(&realm),
        Err(r) => r,
    }
}

#[cfg(test)]
#[path = "add_tests.rs"]
pub(crate) mod tests;

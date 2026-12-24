//! The existing-member path (contract §4.3 option 2): a member who already has a passkey
//! claims the enrolment by signing in on the enrolment page (`/enrolment/claim/start|finish`,
//! the discoverable sign-in with the claim in its finish transaction), or, with a live
//! session, by continuing as the signed-in member (`/enrolment/continue`, no ceremony unless
//! the request needs a fresh one). Either way the enrolment is consumed for that member
//! with outcome `existing`, its roles are added and none removed, each added role is
//! staged as `role.assigned` and nothing else is journaled.
use super::create::{claimable, opened, uniform};
use super::{bound, grantable, live};
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::engine::{self, FailReason, Origin};
use crate::ceremony::rp::{self, tampered};
use crate::ceremony::signin::{self, Extra, Plan};
use crate::ceremony::{bound as session_bound, AUTHZ_CONTINUE};
use crate::cookies::FormPurpose;
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::session::{cookie, SessionCtx};
use crate::stage::{granting_write_with, ClaimedActor, FrontEvent, Staged};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use nbm_store::ceremonies::CeremonyKind;
use nbm_store::enrolments::{self, Outcome};
use nbm_store::{audit, enrol, StoreError};
use nbm_types::{ClientId, InviteId, RoleName, UserId};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::json;
use webauthn_rs_proto::PublicKeyCredential;

const START_ROUTE: &str = "/r/{realm}/enrolment/claim/start";
const FINISH_ROUTE: &str = "/r/{realm}/enrolment/claim/finish";
const CONTINUE_ROUTE: &str = "/r/{realm}/enrolment/continue";

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/enrolment/claim/start", post(start))
        .route("/enrolment/claim/finish", post(finish))
        .route("/enrolment/continue", post(onward))
}

/// The enrolment an existing member claims, as decided before the transaction.
struct Claim {
    invite: InviteId,
    client: ClientId,
    /// The client's current `enrolment.roles` that are active.
    grantable: Vec<RoleName>,
}

/// Inside the transaction: consumes the enrolment for `user` and adds its roles they lack.
/// `None` when it is no longer live. Realm admin is never granted.
fn apply(
    tx: &Transaction,
    c: &Claim,
    origin: &Origin,
    user: UserId,
) -> Result<Option<Extra>, StoreError> {
    let now = origin.at;
    let Some(e) = enrolments::consume(tx, &c.invite, &user, Outcome::Existing, now)? else {
        return Ok(None);
    };
    // The transaction names an enrolment authorize resolved for this very client.
    if e.client_id != c.client {
        return Err(tampered("a pending enrolment belongs to another client"));
    }
    let roles: Vec<_> = (e.roles.into_iter())
        .filter(|r| c.grantable.contains(r))
        .collect();
    let granted = enrol::grant(tx, &user, &roles, false, now)?;
    let events = (granted.roles_added.into_iter())
        .map(|role| Staged {
            event: FrontEvent::RoleAssigned {
                user_id: user,
                role,
                enrolment: Some(c.client),
            },
            actor: ClaimedActor::User(user),
        })
        .collect();
    let details = json!({"client_id": c.client.to_string(), "outcome": Outcome::Existing.as_str()});
    let target = Some(c.invite.to_string());
    let entry = origin.entry_for(Some(user), "enrolment.consumed", target, details);
    Ok(Some((events, vec![entry])))
}

/// Where the pending authorization continues: the page's own transaction only.
fn next(realm: &RealmCtx, txn: &str) -> Response {
    api::ok(&json!({"next": format!("/r/{}/{AUTHZ_CONTINUE}?txn={txn}", realm.slug)}))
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
    match opened(&state, &realm, &ip, &rid, &headers, &body, START_ROUTE).await {
        Ok((e, bound)) => {
            let invite = Some(e.invite_id);
            signin::begin(&state, &realm, &ip, &rid, START_ROUTE, bound, invite).await
        }
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishReq {
    form_token: String,
    ceremony: String,
    credential: PublicKeyCredential,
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
    let claim = Claim {
        invite: e.invite_id,
        client: p.client,
        grantable,
    };
    let (plan, cookie_value, absolute) =
        match Plan::gather(&realm, &headers, &ip, &rid, req.credential).await {
            Ok(v) => v,
            Err(e) => return engine::unavailable(&realm, route, &rid, &e),
        };
    let done = engine::finish(
        &realm,
        &ip,
        &rid,
        route,
        CeremonyKind::Authenticate,
        &req.ceremony,
        bound,
        move |tx, row| {
            signin::run(tx, row, plan, |tx, origin, user| {
                apply(tx, &claim, origin, user)
            })
        },
    )
    .await;
    match done {
        Ok(Ok(())) => signin::with_session(next(&realm, &req.txn), &realm, &cookie_value, absolute),
        // The enrolment went between the check above and the transaction (another finish
        // consumed it, or it expired): the same answer as any enrolment the page can't use.
        Ok(Err(FailReason::EnrolmentGone)) => uniform(),
        Ok(Err(_)) => rp::passkey_failed(&realm),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContinueReq {
    form_token: String,
    txn: String,
}

/// "Continue as": claims the enrolment for the signed-in member without a ceremony, unless the
/// request needs a fresh one, which confirm mode on the sign-in page provides first.
#[allow(clippy::too_many_arguments)]
async fn onward(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    s: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: ContinueReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let form = FormPurpose::Enrolment;
    let token = &req.form_token;
    if let Err(r) = api::guard(state.mac(), &realm, &headers, form, Some(&s.cookie), token) {
        return r;
    }
    let unavailable = |e| engine::unavailable(&realm, CONTINUE_ROUTE, &rid, &e);
    let b = match bound(&state, &realm, &headers) {
        Ok(Some(b)) if b.open.id == req.txn => b,
        Ok(_) => return uniform(),
        Err(e) => return unavailable(e),
    };
    let client = b.pending.client;
    match live(&realm, client, b.enrolment).await {
        Ok(Some(_)) => {}
        Ok(None) => return uniform(),
        Err(e) => return unavailable(e),
    }
    if b.pending
        .needs_ceremony(b.open.created_at, s.auth_time, realm.clock.now())
    {
        return api::ok(&json!({"next": format!("/r/{}/sign-in", realm.slug)}));
    }
    let Some(grantable) = grantable(&realm.config, client) else {
        return uniform();
    };
    let claim = Claim {
        invite: b.enrolment,
        client,
        grantable,
    };
    let origin = Origin::new(&realm, &ip, &rid);
    let (hash, user, epoch) = (s.hash, s.user_id, realm.restore_epoch);
    // The member and the session are checked again here: a member disabled, or a session
    // ended, since the lookup above claims nothing.
    let done = granting_write_with(&realm, move |tx| {
        if session_bound::still_signed_in(tx, &hash, epoch, origin.at, &user)?.is_some() {
            return Ok((false, Vec::new()));
        }
        let Some((events, entries)) = apply(tx, &claim, &origin, user)? else {
            return Ok((false, Vec::new()));
        };
        for entry in &entries {
            audit::append(tx, entry)?;
        }
        Ok((true, events))
    })
    .await;
    match done {
        Ok(true) => next(&realm, &req.txn),
        Ok(false) => uniform(),
        Err(e) => unavailable(e),
    }
}

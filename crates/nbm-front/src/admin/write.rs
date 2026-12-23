//! The admin write engine: the trust boundary of every admin-page write (spec §9).
//!
//! Every write runs in one `BEGIN IMMEDIATE` transaction that re-checks the actor (a live
//! session of an active realm admin who authenticated recently), refuses while the admin
//! socket has an open intent for the realm, runs the action, appends its audit row
//! and stages its journal events. Nothing the page loaded earlier is trusted.
//!
//! Handler order on every admin `POST`: the `SessionCtx` extractor, `JsonBody`, `api::parse`,
//! `api::guard(.., FormPurpose::Admin, Some(&session.cookie), ..)`, then [`run`].
use crate::audit_origin::Origin;
use crate::ceremony::api;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::session::{cookie, SessionCtx, RECENT_AUTH};
use crate::stage::{granting_write_with, ClaimedActor, FrontEvent, Staged};
use axum::http::header::{RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use nbm_store::audit;
use nbm_store::member_admin::Refusal;
use nbm_store::members::{self, UserState};
use nbm_store::witness::{intent_op, WitnessError, FLUSH_INTENT_OP};
use nbm_store::{sessions, StoreError};
use nbm_types::{NbmError, Ulid, UserId};
use rusqlite::Transaction;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// Seconds a client waits before retrying a write refused while an admin intent is open.
pub const ADMIN_BUSY_RETRY: u64 = 2;

/// The admin acting, as re-read inside the write transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actor {
    pub user_id: UserId,
    pub display_name: String,
    pub session_hash: [u8; 32],
    pub public_sid: Ulid,
}

/// Why a write was refused. A refusal writes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deny {
    NotSignedIn,
    NotAdmin,
    ReauthRequired,
    /// An R27 refusal, with the member's display name for the message.
    Refused(Refusal, String),
    RoleInvalid,
    InviteGone,
    /// The realm, or this admin, has as many pending invitations as it may.
    InvitesFull,
    /// This admin made invitations faster than the page allows; retry after the seconds.
    Throttled(u64),
    /// The admin socket has an open intent for the realm.
    AdminBusy,
}

/// The audit row an action asks for. The actor, `at`, `request_id` and `source_ip` are
/// filled by [`run`].
#[derive(Debug, Clone, PartialEq)]
pub struct AuditDraft {
    pub event: &'static str,
    pub target: String,
    pub details: Value,
}

/// What an action did: its value, the events to stage (claimed by the actor), its audit rows
/// (none for a no-op) and whether it ended the actor's own session.
#[derive(Debug, Clone, PartialEq)]
pub struct Effect<T> {
    pub value: T,
    pub events: Vec<FrontEvent>,
    pub audits: Vec<AuditDraft>,
    pub ended_own_session: bool,
}

/// The actor behind the session `hash`, checked inside the caller's transaction: the session
/// is live, its user is an active realm admin, and `now - auth_time <= RECENT_AUTH`.
///
/// # Errors
/// A store error.
pub fn actor_in_tx(
    tx: &Transaction,
    hash: &[u8; 32],
    now: i64,
    epoch: Option<i64>,
) -> Result<Result<Actor, Deny>, StoreError> {
    let Some(live) = sessions::live(tx, hash, now, epoch)? else {
        return Ok(Err(Deny::NotSignedIn));
    };
    let Some(facts) = members::user_facts(tx, &live.user_id)?
        .filter(|f| f.state == UserState::Active && f.realm_admin)
    else {
        return Ok(Err(Deny::NotAdmin));
    };
    if now.saturating_sub(live.auth_time) > RECENT_AUTH {
        return Ok(Err(Deny::ReauthRequired));
    }
    Ok(Ok(Actor {
        user_id: live.user_id,
        display_name: facts.display_name,
        session_hash: *hash,
        public_sid: live.public_sid,
    }))
}

/// Whether an open admin intent for the realm forbids a page write. Only no intent,
/// or a plain flush's, lets the write through: rolling a flush forward touches nothing an R27
/// guard reads, while any other op (or a file that can't be read as an intent) might. An
/// I/O failure is a store error, never a guess.
fn admin_busy(realm: &RealmCtx, witness_dir: &Path) -> Result<bool, StoreError> {
    match intent_op(witness_dir, &realm.realm_id) {
        Ok(None) => Ok(false),
        Ok(Some(op)) => Ok(op != FLUSH_INTENT_OP),
        Err(e @ WitnessError::Bad { .. }) => {
            realm.logger.emit_coalesced(
                &format!("admin_intent_unreadable {}", realm.realm_id),
                Line::new(
                    Level::Error,
                    "admin_intent_unreadable",
                    format!("admin writes are refused until admin recovers it: {e}"),
                )
                .realm(&realm.slug),
            );
            Ok(true)
        }
        Err(e @ WitnessError::Io { .. }) => Err(StoreError::Witness(e)),
    }
}

fn sqlite(tx: &Transaction, source: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(Into::into).unwrap_or_default(),
        source,
    }
}

/// An action's result: what it did, or why it refused.
pub type Outcome<T> = Result<Effect<T>, Deny>;

/// What `in_tx` needs from the request.
struct Request {
    realm: RealmCtx,
    hash: [u8; 32],
    witness_dir: PathBuf,
    origin: Origin,
}

/// Everything inside the transaction, judged at the moment the write lock is held. The action
/// runs under a savepoint: a refusal rolls back whatever it wrote, so a `Deny` never commits a
/// change.
fn in_tx<T>(
    tx: &Transaction,
    req: Request,
    f: impl FnOnce(&Transaction, &Actor, i64) -> Result<Outcome<T>, StoreError>,
) -> Result<(Outcome<T>, Vec<Staged>), StoreError> {
    let now = req.realm.clock.now();
    let actor = match actor_in_tx(tx, &req.hash, now, req.realm.restore_epoch)? {
        Ok(a) => a,
        Err(d) => return Ok((Err(d), Vec::new())),
    };
    // Admin writes a member op's intent while it holds the store's write lock and removes it
    // only once the commit or recovery has finished, so this check under our own lock is
    // race-free.
    if admin_busy(&req.realm, &req.witness_dir)? {
        return Ok((Err(Deny::AdminBusy), Vec::new()));
    }
    tx.execute_batch("SAVEPOINT admin_write")
        .map_err(|e| sqlite(tx, e))?;
    let effect = match f(tx, &actor, now)? {
        Ok(e) => e,
        Err(d) => {
            tx.execute_batch("ROLLBACK TO admin_write; RELEASE admin_write")
                .map_err(|e| sqlite(tx, e))?;
            return Ok((Err(d), Vec::new()));
        }
    };
    tx.execute_batch("RELEASE admin_write")
        .map_err(|e| sqlite(tx, e))?;
    let origin = Origin {
        at: now,
        ..req.origin
    };
    for d in &effect.audits {
        let target = Some(d.target.clone());
        let entry = origin.entry_for(Some(actor.user_id), d.event, target, d.details.clone());
        audit::append(tx, &entry)?;
    }
    let staged = effect
        .events
        .iter()
        .map(|event| Staged {
            event: event.clone(),
            actor: ClaimedActor::User(actor.user_id),
        })
        .collect();
    Ok((Ok(effect), staged))
}

/// Runs the admin action `f` for the session's actor (see the module docs) and answers a
/// refusal or a store failure; `route` is the endpoint's template, for the log.
///
/// # Errors
/// The response for a [`Deny`], or `503 unavailable` for a store failure (logged once).
pub async fn run<T: Send + 'static>(
    state: &AppState,
    realm: &RealmCtx,
    session: &SessionCtx,
    rid: &RequestId,
    ip: &ClientIp,
    route: &'static str,
    f: impl FnOnce(&Transaction, &Actor, i64) -> Result<Outcome<T>, StoreError> + Send + 'static,
) -> Result<Effect<T>, Response> {
    let req = Request {
        realm: realm.clone(),
        hash: session.hash,
        witness_dir: state.paths().witness_dir(),
        origin: Origin::new(realm, ip, rid),
    };
    let written = granting_write_with(realm, move |tx| in_tx(tx, req, f)).await;
    match written {
        Ok(Ok(effect)) => Ok(effect),
        Ok(Err(deny)) => Err(refusal(realm, deny)),
        Err(e) => Err(unavailable(realm, route, rid, &e)),
    }
}

/// One coalesced `admin_write_unavailable` line per realm, then `503 unavailable`.
#[must_use]
pub fn unavailable(
    realm: &RealmCtx,
    route: &'static str,
    rid: &RequestId,
    e: &NbmError,
) -> Response {
    realm.logger.emit_coalesced(
        &format!("admin_write_unavailable {}", realm.realm_id),
        Line::new(
            Level::Error,
            "admin_write_unavailable",
            format!(
                "an admin write could not be served: {}: {}",
                e.code.as_str(),
                e.message
            ),
        )
        .route(route)
        .realm(&realm.slug)
        .request_id(rid.0),
    );
    api::unavailable()
}

/// The response for a refusal.
#[must_use]
pub fn refusal(realm: &RealmCtx, deny: Deny) -> Response {
    let (code, status, member) = match deny {
        Deny::NotSignedIn => (PageCode::NotSignedIn, StatusCode::UNAUTHORIZED, None),
        // The same body as a failed origin or form-token check.
        Deny::NotAdmin => (PageCode::Forbidden, StatusCode::FORBIDDEN, None),
        Deny::ReauthRequired => (PageCode::ReauthRequired, StatusCode::FORBIDDEN, None),
        Deny::Refused(r, name) => {
            let (code, status) = match r {
                Refusal::LastActiveAdmin => (PageCode::LastAdmin, StatusCode::CONFLICT),
                Refusal::LastSignableAdmin => (PageCode::LastSignableAdmin, StatusCode::CONFLICT),
                Refusal::Disabled => (PageCode::MemberDisabled, StatusCode::CONFLICT),
                Refusal::NoSuchMember => (PageCode::NoSuchMember, StatusCode::NOT_FOUND),
            };
            (code, status, Some(name))
        }
        Deny::RoleInvalid => {
            return ApiError::of(PageCode::RoleInvalid)
                .at("roles")
                .into_response(StatusCode::BAD_REQUEST)
        }
        Deny::InviteGone => (PageCode::InviteGone, StatusCode::CONFLICT, None),
        Deny::InvitesFull => (PageCode::InvitesFull, StatusCode::CONFLICT, None),
        Deny::Throttled(retry_after) => return api::throttled(retry_after),
        Deny::AdminBusy => {
            let mut resp =
                ApiError::of(PageCode::AdminBusy).into_response(StatusCode::SERVICE_UNAVAILABLE);
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(ADMIN_BUSY_RETRY));
            return resp;
        }
    };
    let realm_name = realm.config.realm.display_name.as_str();
    let vars = [
        ("member", member.as_deref().unwrap_or("")),
        ("realm", realm_name),
    ];
    ApiError::new(code, &vars).into_response(status)
}

/// `200 {"next": next}`. A write that ended the actor's own session clears the session
/// cookie and sends them to sign in instead.
#[must_use]
pub fn reply(realm: &RealmCtx, next: String, ended_own_session: bool) -> Response {
    reply_with(realm, Map::new(), next, ended_own_session)
}

/// [`reply`] with the fields of `body` alongside `next`.
#[must_use]
pub fn reply_with(
    realm: &RealmCtx,
    mut body: Map<String, Value>,
    next: String,
    ended_own_session: bool,
) -> Response {
    let next = if ended_own_session {
        format!("/r/{}/sign-in", realm.slug)
    } else {
        next
    };
    body.insert("next".to_owned(), Value::String(next));
    let mut resp = api::ok(&Value::Object(body));
    if ended_own_session {
        resp.headers_mut()
            .append(SET_COOKIE, cookie::clear_session(&realm.slug));
    }
    resp
}

#[cfg(test)]
#[path = "write_tests.rs"]
pub(crate) mod tests;

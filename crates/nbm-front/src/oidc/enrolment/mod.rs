//! App enrolment through authorize (contract §4.3, §4.10). An authorize
//! request carrying `enrolment` finds it, seals the transaction, and only then detaches the
//! token, without consuming the enrolment; it sends the browser to the
//! enrolment page, which runs the invite ceremony for a new member keyed by the authorization
//! transaction, never by a token. Every refusal is one `access_denied` with one description.
pub mod claim;
pub mod create;
pub mod page;

use crate::cookies::TxnPayload;
use crate::http::state::AppState;
use crate::oidc::authorize::error;
use crate::oidc::authorize::txn::Pending;
use crate::pages::PageCtx;
use crate::realm_ctx::RealmCtx;
use crate::session::cookie;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Router;
use nbm_store::ceremonies;
use nbm_store::enrolments::{self, LiveEnrolment};
use nbm_store::{ClientKind, RealmConfig, RoleState};
use nbm_types::{ClientId, InviteId, NbmError, RedirectUri, RoleName};
use sha2::{Digest, Sha256};

/// The enrolment page's path under `/r/{realm}/`.
pub const PATH: &str = "enrolment";
/// The one description of every refused enrolment (contract §4.3).
const REFUSED: &str = "The sign-up link has expired or was already used.";
const PREFIX: &str = "nbmen_";

/// The uniform refusal: `access_denied` to `to`, with `state` and `iss`. Unknown, expired,
/// consumed, voided, another client's, and a client that no longer has `enrolment` all give it.
#[must_use]
pub fn refused(realm: &RealmCtx, ctx: &PageCtx, to: &RedirectUri, state: Option<&str>) -> Response {
    error(realm, ctx, to, "access_denied", REFUSED, state)
}

/// The SHA-256 of a well-formed token's text; `None` for any other shape.
fn token_hash(token: &str) -> Option<[u8; 32]> {
    let body = token.strip_prefix(PREFIX)?;
    cookie::well_formed(body).then(|| Sha256::digest(token.as_bytes()).into())
}

/// The roles `client` may grant through an enrolment now: its `enrolment.roles` that are
/// active. `None` when it is not an app client with `enrolment`.
#[must_use]
pub fn grantable(cfg: &RealmConfig, client: ClientId) -> Option<Vec<RoleName>> {
    let entry = cfg
        .clients
        .iter()
        .find(|c| c.client_id == client && c.kind == ClientKind::App)?;
    let active = |r: &RoleName| {
        cfg.roles
            .iter()
            .any(|e| e.name == *r && e.state == RoleState::Active)
    };
    let roles = &entry.enrolment.as_ref()?.roles;
    Some(roles.iter().filter(|r| active(r)).cloned().collect())
}

/// An enrolment `token` names, found but not yet detached from it.
pub struct Found {
    pub id: InviteId,
    hash: [u8; 32],
    client: ClientId,
}

/// The live enrolment `token` names, when `client` created it and still has `enrolment`.
/// Read-only: the caller detaches it with [`detach`] once nothing else can fail.
///
/// # Errors
/// A store failure.
pub async fn find(
    realm: &RealmCtx,
    client: ClientId,
    token: &str,
) -> Result<Option<Found>, NbmError> {
    let Some(hash) = token_hash(token) else {
        return Ok(None);
    };
    if grantable(&realm.config, client).is_none() {
        return Ok(None);
    }
    let now = realm.clock.now();
    let found = realm
        .store
        .read(move |tx| enrolments::live_by_token(tx, &hash, now))
        .await?;
    Ok(found.filter(|e| e.client_id == client).map(|e| Found {
        id: e.invite_id,
        hash,
        client,
    }))
}

/// Detaches `found`'s token from its enrolment, which the browser's authorization
/// transaction then carries by id: the token is accepted once. `false` when the enrolment
/// stopped being live, or another request detached it first.
///
/// # Errors
/// A store failure.
pub async fn detach(realm: &RealmCtx, found: &Found) -> Result<bool, NbmError> {
    let (hash, client, id, now) = (found.hash, found.client, found.id, realm.clock.now());
    let taken = realm
        .store
        .write(move |tx| enrolments::take_by_token(tx, &hash, &client, now))
        .await?;
    Ok(taken.is_some_and(|e| e.invite_id == id))
}

/// Whether the browser's authorization transaction carries an enrolment that is still live
/// and that this browser has acted on: it holds a live ceremony for that enrolment, started
/// from its pre-session cookie. The enrolment page starts one only from the person's press
/// (a registration, or the sign-in that claims the enrolment), so a transaction that a
/// navigation alone set, from any site, is not held on to, nor is one that a ceremony of
/// another page happens to share a browser with.
///
/// # Errors
/// A store failure, or a sealed transaction that does not parse.
pub async fn pending(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
) -> Result<bool, NbmError> {
    let Some(b) = bound(state, realm, headers)? else {
        return Ok(false);
    };
    let Some(pre) = cookie::pre_value(headers) else {
        return Ok(false);
    };
    let (browser, now, invite) = (cookie::hash(pre), realm.clock.now(), b.enrolment);
    let engaged = realm
        .store
        .read(move |tx| ceremonies::live_for_invite(tx, &browser, &invite, now))
        .await?;
    if !engaged {
        return Ok(false);
    }
    Ok(live(realm, b.pending.client, b.enrolment).await?.is_some())
}

/// Whether the browser's transaction carries an enrolment that [`pending`] does not hold: a
/// page other than the enrolment page's own never carries such a transaction on.
///
/// # Errors
/// As [`pending`].
pub async fn stray(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
) -> Result<bool, NbmError> {
    Ok(bound(state, realm, headers)?.is_some() && !pending(state, realm, headers).await?)
}

/// Enrolment `id`, while it is live, `client` created it and still has `enrolment`.
///
/// # Errors
/// A store failure.
pub async fn live(
    realm: &RealmCtx,
    client: ClientId,
    id: InviteId,
) -> Result<Option<LiveEnrolment>, NbmError> {
    if grantable(&realm.config, client).is_none() {
        return Ok(None);
    }
    let now = realm.clock.now();
    let found = realm
        .store
        .read(move |tx| enrolments::live_by_id(tx, &id, now))
        .await?;
    Ok(found.filter(|e| e.client_id == client))
}

/// The browser's pending authorization, when it carries an app enrolment.
pub struct Bound {
    pub open: TxnPayload,
    pub pending: Pending,
    pub enrolment: InviteId,
}

/// The transaction cookie's pending authorization with an enrolment; `None` without a live
/// transaction or without an enrolment in it.
///
/// # Errors
/// `internal` when a sealed transaction does not parse.
pub fn bound(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
) -> Result<Option<Bound>, NbmError> {
    let Some(open) = realm.open_authz(state.mac(), headers) else {
        return Ok(None);
    };
    let pending = Pending::from_data(&open.data).ok_or_else(|| {
        NbmError::internal(
            "a sealed authorization transaction does not parse",
            "report this as a bug",
        )
    })?;
    Ok(pending.enrolment.map(|enrolment| Bound {
        open,
        pending,
        enrolment,
    }))
}

/// The enrolment page and its endpoints, under `/r/{realm}`.
pub(crate) fn routes() -> Router<AppState> {
    (Router::new().merge(page::routes()))
        .merge(create::routes())
        .merge(claim::routes())
}

#[cfg(test)]
#[path = "claim_tests.rs"]
mod claim_tests;
#[cfg(test)]
#[path = "create_tests.rs"]
mod create_tests;
#[cfg(test)]
#[path = "harness_tests.rs"]
pub(crate) mod harness;
#[cfg(test)]
#[path = "held_tests.rs"]
mod held_tests;
#[cfg(test)]
#[path = "page_tests.rs"]
mod page_tests;

//! What the two ceremonies of a signed-in member (adding a passkey, recent authentication)
//! share. Their forms are bound to the realm session cookie rather than the pre-session one,
//! so the cookie value that binds a token also binds the ceremony, by its hash.
use crate::ceremony::api;
use crate::ceremony::engine::FailReason;
use crate::cookies::{self, FormPurpose};
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::realm_ctx::RealmCtx;
use crate::session::{cookie, SessionCtx};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nbm_store::members::{self, UserState};
use nbm_store::{sessions, StoreError};
use nbm_types::UserId;
use rusqlite::Transaction;
use serde::Deserialize;

/// The body of a start: only the form token.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartReq {
    pub form_token: String,
}

/// The session cookie value the browser sent, if it is well formed.
fn session_cookie<'a>(realm: &RealmCtx, headers: &'a HeaderMap) -> Option<&'a str> {
    cookies::cookie(headers, &cookie::session_name(&realm.slug)).filter(|v| cookie::well_formed(v))
}

/// The origin check and the start token of `purpose` for a signed-in caller; returns the hash the
/// ceremony is bound to.
///
/// # Errors
/// `403 forbidden`.
pub fn guard_start(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
    ctx: &SessionCtx,
    purpose: FormPurpose,
    token: &str,
) -> Result<[u8; 32], Response> {
    api::guard(
        state.mac(),
        realm,
        headers,
        purpose,
        Some(&ctx.cookie),
        token,
    )?;
    Ok(ctx.hash)
}

/// The origin check and the finish token of `purpose` against the session cookie the browser sent; returns
/// the hash the ceremony is bound to. A finish does not look the session up first: whether it
/// still stands is decided inside the finish transaction, and a session that has ended is one
/// more refusal the ceremony counts.
///
/// # Errors
/// `403 forbidden`.
pub fn guard_finish(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
    purpose: FormPurpose,
    token: &str,
) -> Result<[u8; 32], Response> {
    let bound = session_cookie(realm, headers);
    let value = api::guard(state.mac(), realm, headers, purpose, bound, token)?;
    Ok(cookie::hash(value))
}

/// A start and a finish token of `purposes`, bound to the session cookie value `cookie`.
///
/// # Errors
/// `internal` when the cookie value cannot bind a token.
pub fn tokens(
    state: &AppState,
    realm: &RealmCtx,
    cookie: &str,
    (start, finish): (FormPurpose, FormPurpose),
) -> Result<(String, String), nbm_types::NbmError> {
    let bound = cookies::BoundCookie::new(cookie)?;
    let now = realm.clock.now();
    let of = |p| cookies::FormToken::issue(state.mac(), p, &realm.realm_id, bound, now);
    Ok((of(start), of(finish)))
}

/// The `403` a start answers when the last authentication is too old.
#[must_use]
pub fn reauth_required() -> Response {
    ApiError::of(PageCode::ReauthRequired).into_response(StatusCode::FORBIDDEN)
}

/// Inside a finish: the user is still active and the session the ceremony was bound to is
/// still live and still theirs. `None` means it is.
///
/// # Errors
/// A store error.
pub fn still_signed_in(
    tx: &Transaction,
    session: &[u8; 32],
    epoch: Option<i64>,
    now: i64,
    user: &UserId,
) -> Result<Option<FailReason>, StoreError> {
    match members::user_facts(tx, user)? {
        Some(f) if f.state == UserState::Active => {}
        Some(_) => return Ok(Some(FailReason::UserInactive)),
        None => return Ok(Some(FailReason::Missing)),
    }
    let live = sessions::live(tx, session, now, epoch)?;
    Ok(live
        .is_none_or(|l| l.user_id != *user)
        .then_some(FailReason::Missing))
}

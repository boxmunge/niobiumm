//! Front sessions: who the realm session cookie says the caller is.
pub mod cookie;

use crate::cookies as cookie_jar;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::page;
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::realm_ctx::RealmCtx;
use axum::extract::FromRequestParts;
use axum::http::header::LOCATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use nbm_store::sessions::{self, TOUCH_INTERVAL};
use nbm_types::{ErrorCode, NbmError, Ulid, UserId};

/// A session counts as recently authenticated for this many seconds after `auth_time`.
pub const RECENT_AUTH: i64 = 900;

/// The last second at which an authentication at `auth_time` still counts as recent.
#[must_use]
pub fn recent_until(auth_time: i64) -> i64 {
    auth_time.saturating_add(RECENT_AUTH)
}

/// A live session. `Debug` hides the cookie value.
#[derive(Clone)]
pub struct SessionCtx {
    pub hash: [u8; 32],
    pub cookie: String,
    pub public_sid: Ulid,
    pub user_id: UserId,
    pub auth_time: i64,
    pub credential_row: Option<i64>,
    /// The `amr` claim the session was opened with, as stored (a JSON array).
    pub amr: String,
}

impl std::fmt::Debug for SessionCtx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCtx")
            .field("public_sid", &self.public_sid)
            .field("user_id", &self.user_id)
            .field("auth_time", &self.auth_time)
            .field("credential_row", &self.credential_row)
            .finish_non_exhaustive()
    }
}

impl SessionCtx {
    /// Whether the user authenticated within the last [`RECENT_AUTH`] seconds.
    #[must_use]
    pub fn recent(&self, now: i64) -> bool {
        now.saturating_sub(self.auth_time) <= RECENT_AUTH
    }

    /// The last second at which the session still counts as recently authenticated.
    #[must_use]
    pub fn recent_until(&self) -> i64 {
        recent_until(self.auth_time)
    }
}

/// The realm's idle session lifetime, in seconds.
///
/// # Errors
/// `internal` when it does not fit a timestamp.
pub fn idle_seconds(realm: &RealmCtx) -> Result<i64, NbmError> {
    i64::try_from(realm.config.realm.idle_seconds).map_err(|_| {
        NbmError::new(
            ErrorCode::Internal,
            Some("/realm/idle_seconds".into()),
            "The realm's idle lifetime does not fit a timestamp.",
            "Set a smaller idle_seconds.",
        )
    })
}

/// This realm's own session cookie, when the browser sent a well-formed one.
fn sent<'h>(realm: &RealmCtx, headers: &'h HeaderMap) -> Option<&'h str> {
    cookie_jar::cookie(headers, &cookie::session_name(&realm.slug))
        .filter(|v| cookie::well_formed(v))
}

/// Whether this realm's session cookie names a session that would be live but for its user
/// no longer being active. Only reads.
///
/// # Errors
/// The realm is not ready, or the store fails.
pub async fn held_by_inactive(realm: &RealmCtx, headers: &HeaderMap) -> Result<bool, NbmError> {
    let Some(value) = sent(realm, headers) else {
        return Ok(false);
    };
    let hash = cookie::hash(value);
    let (now, epoch) = (realm.clock.now(), realm.restore_epoch);
    realm
        .store
        .read(move |tx| sessions::held_by_inactive(tx, &hash, now, epoch))
        .await
}

/// The session behind this realm's own cookie, if it is live and its member's access is not
/// being removed ([`crate::admin_busy::ending`]). Moves the idle expiry at most once per
/// minute; a request that needs no touch only reads.
///
/// # Errors
/// The realm is not ready, admin's record of a change in progress can't be read, or the
/// store fails.
pub async fn current(
    realm: &RealmCtx,
    headers: &HeaderMap,
) -> Result<Option<SessionCtx>, NbmError> {
    let Some(value) = sent(realm, headers) else {
        return Ok(None);
    };
    let hash = cookie::hash(value);
    let (now, epoch) = (realm.clock.now(), realm.restore_epoch);
    let idle = idle_seconds(realm)?;
    let ending = crate::admin_busy::ending(realm)?;
    let Some(seen) = realm
        .store
        .read(move |tx| sessions::live(tx, &hash, now, epoch))
        .await?
        .filter(|l| !ending.member(&l.user_id, "session use"))
    else {
        return Ok(None);
    };
    let live = if now.saturating_sub(seen.last_seen_at) >= TOUCH_INTERVAL {
        // The session may have ended since the read: decide again under the write lock.
        realm
            .store
            .write(move |tx| {
                let live = sessions::live(tx, &hash, now, epoch)?;
                if live.is_some() {
                    sessions::touch(tx, &hash, now, idle)?;
                }
                Ok(live)
            })
            .await?
    } else {
        Some(seen)
    };
    Ok(live.map(|l| SessionCtx {
        hash,
        cookie: value.to_owned(),
        public_sid: l.public_sid,
        user_id: l.user_id,
        auth_time: l.auth_time,
        credential_row: l.credential_row,
        amr: l.amr,
    }))
}

// The slug was validated when the realm was loaded, so the path is visible ASCII.
#[allow(clippy::expect_used)]
fn not_signed_in(realm: &RealmCtx, method: &Method) -> Response {
    if method == Method::GET || method == Method::HEAD {
        let to = HeaderValue::try_from(format!("/r/{}/sign-in", realm.slug))
            .expect("a validated slug makes a valid header value");
        return (StatusCode::SEE_OTHER, [(LOCATION, to)]).into_response();
    }
    ApiError::of(PageCode::NotSignedIn).into_response(StatusCode::UNAUTHORIZED)
}

impl FromRequestParts<AppState> for SessionCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let realm = RealmCtx::from_request_parts(parts, state).await?;
        match current(&realm, &parts.headers).await {
            Ok(Some(s)) => Ok(s),
            Ok(None) => Err(not_signed_in(&realm, &parts.method)),
            Err(e) => {
                realm.logger.emit_coalesced(
                    &format!("session_lookup_failed {}", realm.realm_id),
                    Line::new(
                        Level::Error,
                        "session_lookup_failed",
                        format!(
                            "the session lookup failed: {}: {}",
                            e.code.as_str(),
                            e.message
                        ),
                    )
                    .realm(&realm.slug),
                );
                let nonce = CspNonce::from_request_parts(parts, state).await?;
                let status = if e.code == ErrorCode::RealmNotReady {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                Err(page::error(status, &nonce))
            }
        }
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

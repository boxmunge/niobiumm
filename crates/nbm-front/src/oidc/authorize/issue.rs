//! Authorization code issuance (contract §4.3 "Success"): `nbmac_` + 256 random bits, only
//! the SHA-256 stored, sixty seconds, bound to the client, the exact redirect URI, the
//! challenge, the nonce, the session and its `auth_time`. Codes are not journaled.
use super::redirect;
use super::txn::Pending;
use crate::pages::PageCtx;
use crate::realm_ctx::RealmCtx;
use crate::session::{cookie, SessionCtx};
use axum::response::Response;
use nbm_store::codes::{self, NewCode};
use nbm_store::enrolments::Outcome;
use nbm_store::members::{self, UserState};
use nbm_store::sessions;
use nbm_types::NbmError;
use sha2::{Digest, Sha256};

const PREFIX: &str = "nbmac_";

/// Why no code was issued: the session stopped being live after the caller looked it up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// The session ended or expired; the user may sign in again.
    Ended,
    /// The session's user is no longer active (contract §4.3 `access_denied`).
    Disabled,
}

/// Issues a code for `p` from `session`, with the session's `amr` and the outcome of the app
/// enrolment it completes, if any. The session is checked again inside the write, so one that
/// ended (or whose user was disabled) since the caller looked it up gets no code. Returns the
/// code text.
///
/// # Errors
/// No randomness or a store failure.
pub async fn code(
    realm: &RealmCtx,
    session: &SessionCtx,
    p: &Pending,
    amr: &str,
    enrolment: Option<Outcome>,
) -> Result<Result<String, Lost>, NbmError> {
    let text = format!("{PREFIX}{}", cookie::new_secret()?);
    let (now, epoch) = (realm.clock.now(), realm.restore_epoch);
    let row = NewCode {
        hash: Sha256::digest(text.as_bytes()).into(),
        client_id: p.client,
        redirect_uri: p.redirect_uri.clone(),
        challenge: p.challenge.clone(),
        nonce: p.nonce.clone(),
        scope: p.scope.as_str().to_owned(),
        session_hash: session.hash,
        user_id: session.user_id,
        auth_time: session.auth_time,
        amr: amr.to_owned(),
        now,
        enrolment,
    };
    let (hash, user) = (session.hash, session.user_id);
    let issued = realm
        .store
        .write(move |tx| {
            if sessions::live(tx, &hash, now, epoch)?.is_some_and(|l| l.user_id == user) {
                codes::insert(tx, &row)?;
                return Ok(Ok(()));
            }
            let active =
                members::user_facts(tx, &user)?.is_some_and(|f| f.state == UserState::Active);
            Ok(Err(if active { Lost::Ended } else { Lost::Disabled }))
        })
        .await?;
    Ok(issued.map(|()| text))
}

/// The success redirect: `code`, then `state` when the request had one, then `iss`.
#[must_use]
pub fn success(realm: &RealmCtx, ctx: &PageCtx, p: &Pending, code: &str) -> Response {
    let mut pairs = vec![("code", code)];
    if let Some(s) = p.state.as_deref() {
        pairs.push(("state", s));
    }
    redirect(realm, ctx, &p.redirect_uri, &pairs)
}

//! The start and finish halves every WebAuthn ceremony shares (spec §5).
//!
//! A start is volume-limited per address, then checked against the open-ceremony caps with
//! reads alone and, if they allow it, inserted under them in one write. A start the caps refuse
//! takes no write lock. A finish is
//! failure-limited per browser, and per address unless it names a live ceremony of the
//! browser; in one transaction it consumes the ceremony
//! row, takes a savepoint and runs the ceremony's own effects (verification included, on the
//! blocking pool). A failure rolls back to the savepoint, so the row stays consumed while
//! nothing else the effects did survives; the failure is then counted against the address.
pub(crate) use crate::audit_origin::Origin;
use crate::ceremony::api;
use crate::ceremony::failure_audit::{self, Unrecorded};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::rate::{self, Decision, FailureBucket, Levels, RateKey};
use crate::rate_browser::BrowserKey;
use crate::realm_ctx::RealmCtx;
use crate::stage::{granting_write_with, Staged};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::audit::{self, AuditEntry};
use nbm_store::ceremonies::{self, Caps, CeremonyKind, Inserted, NewCeremony, Taken, TakenRow};
use nbm_store::{credentials, StoreError};
use nbm_types::{ErrorCode, InviteId, NbmError, Ulid, UserId};
use rusqlite::Transaction;
use serde_json::json;
use sha2::{Digest, Sha256};

/// `N` bytes from the OS.
///
/// # Errors
/// `internal` when the OS gives no randomness.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], NbmError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("the OS gave no randomness: {e}"),
            "Check the host's random source.",
        )
    })?;
    Ok(b)
}

/// A random ULID.
///
/// # Errors
/// `internal` when the OS gives no randomness.
pub fn random_ulid() -> Result<Ulid, NbmError> {
    random_bytes().map(Ulid::from_bytes)
}

/// A new ceremony id: 32 random bytes as unpadded base64url, with the SHA-256 of that text
/// (the only form in which it is stored).
///
/// # Errors
/// `internal` when the OS gives no randomness.
pub fn ceremony_id() -> Result<(String, [u8; 32]), NbmError> {
    let id = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
    let hash = ceremony_hash(&id);
    Ok((id, hash))
}

/// The stored form of a ceremony id.
#[must_use]
pub fn ceremony_hash(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

/// The address a ceremony counts against: `sha256(rate_salt || "ceremony" || 0x00 || key)`.
#[must_use]
pub fn ip_hash(realm: &RealmCtx, ip: &ClientIp) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(realm.rate_salt);
    h.update(b"ceremony");
    h.update([0u8]);
    h.update(ip.rate_key().as_str().as_bytes());
    h.finalize().into()
}

/// Starts a minute one wider IPv6 prefix may make: a few addresses' worth.
fn wide_starts(per_key: u32) -> u32 {
    per_key.saturating_mul(4)
}

/// What a start counts under, each with its limit a minute. A signed-in member's starts
/// (reauthentication, adding a passkey) count under the member, so the anonymous starts sent
/// from a shared address never use them up. Every other start counts under the address, and
/// an IPv6 source also under its wider prefix, so one allocation cannot present its many
/// `/64` keys as many sources.
fn start_keys(
    ip: &ClientIp,
    kind: CeremonyKind,
    user_id: Option<UserId>,
    per_min: u32,
) -> Result<Vec<(RateKey, u32)>, StartError> {
    if matches!(
        kind,
        CeremonyKind::Reauthenticate | CeremonyKind::RegisterAdd
    ) {
        let Some(user) = user_id else {
            let what = "a signed-in ceremony was started without its member";
            return Err(StartError::Failed(crate::ceremony::rp::internal(
                what.into(),
            )));
        };
        return Ok(vec![(RateKey::User(user), per_min)]);
    }
    let mut keys = vec![(RateKey::Ip(ip.rate_key()), per_min)];
    if let Some(w) = ip.wide_rate_key() {
        keys.push((RateKey::Ip(w), wide_starts(per_min)));
    }
    Ok(keys)
}

#[derive(Debug)]
pub enum StartError {
    /// Over the start rate or an open-ceremony cap: `429` after this many seconds.
    Throttled(u64),
    /// The ceremony state is over the stored limit.
    TooLarge,
    /// The store failed; `503`.
    Failed(NbmError),
}

/// Starts a ceremony bound to `bound_hash` and returns its id.
///
/// # Errors
/// See [`StartError`].
#[allow(clippy::too_many_arguments)]
pub async fn start(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    kind: CeremonyKind,
    bound_hash: [u8; 32],
    user_id: Option<UserId>,
    invite_id: Option<InviteId>,
    state_blob: Vec<u8>,
) -> Result<String, StartError> {
    let now = realm.clock.now();
    let eff = realm.config.realm.effective_limits();
    let starts = &state.volume().ceremony_start;
    let per_min = eff.ceremony_starts_per_ip_per_min;
    // Counted under every key or none, so a start one key refuses uses up none of the others.
    let keys = start_keys(ip, kind, user_id, per_min)?;
    if let Decision::Throttled { retry_after } = starts.allow_all(&realm.realm_id, &keys, now) {
        rate::throttled_by(realm, Some("ceremony_starts_per_ip_per_min"));
        return Err(StartError::Throttled(retry_after));
    }
    if state_blob.len() > ceremonies::STATE_MAX {
        return Err(StartError::TooLarge);
    }
    let (id, hash) = ceremony_id().map_err(StartError::Failed)?;
    let row = NewCeremony {
        hash,
        kind,
        bound_cookie_hash: bound_hash,
        ip_key_hash: ip_hash(realm, ip),
        user_id,
        invite_id,
        state: state_blob,
    };
    let caps = Caps::from(&eff);
    let (cookie, ip_key) = (row.bound_cookie_hash, row.ip_key_hash);
    let inserted = realm
        .store
        .write_unless(
            move |tx| ceremonies::check(tx, &cookie, &ip_key, kind, now, &caps),
            move |tx| ceremonies::insert(tx, &row, now, &caps),
        )
        .await;
    let inserted = match inserted {
        Ok(Ok(i)) => i,
        Ok(Err(capped)) => capped.into(),
        Err(e) => return Err(StartError::Failed(e)),
    };
    match inserted {
        Inserted::Ok => Ok(id),
        Inserted::Capped { retry_after, limit } => {
            rate::throttled_by(realm, Some(limit));
            Err(StartError::Throttled(retry_after))
        }
    }
}

/// What a successful finish produced, with the journal events and audit records to commit.
#[derive(Debug)]
pub struct Done<T> {
    pub value: T,
    pub events: Vec<Staged>,
    pub audit: Vec<AuditEntry>,
}

/// Why a finish failed. Only the audit record and the log say which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailReason {
    /// No ceremony with this id for this cookie and kind.
    Missing,
    /// Past its lifetime, or started before the realm's restore.
    Expired,
    /// The authenticator's answer did not verify; the detail names the check.
    Verify(&'static str),
    /// The credential's signature counter went backwards; it is flagged.
    CounterRegression {
        row: i64,
    },
    UserInactive,
    InviteGone,
    /// A verified sign-in whose app enrolment was no longer live inside its transaction.
    EnrolmentGone,
    /// The credential is already registered.
    Duplicate,
}

impl FailReason {
    /// The reason as the audit record and the log give it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Expired => "expired",
            Self::Verify(detail) => detail,
            Self::CounterRegression { .. } => "counter_regression",
            Self::UserInactive => "user_inactive",
            Self::InviteGone => "invite_gone",
            Self::EnrolmentGone => "enrolment_gone",
            Self::Duplicate => "duplicate",
        }
    }
}

/// A failed ceremony, with the user it was about when the effects identified one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub reason: FailReason,
    pub user_id: Option<UserId>,
}

fn sqlite(tx: &Transaction, source: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(Into::into).unwrap_or_default(),
        source,
    }
}

/// Records a failure inside the open savepoint, after undoing the effects: `signin.failed`
/// for an authentication, and the flag plus `credential.counter_regression` for a counter that
/// went backwards. A sign-in's `signin.failed` is bounded by [`failure_audit`]; the answer is
/// why it was left out, if it was.
fn record(
    tx: &Transaction,
    kind: CeremonyKind,
    f: &Failure,
    origin: &Origin,
    salt: &[u8; 32],
) -> Result<Option<Unrecorded>, StoreError> {
    tx.execute_batch("ROLLBACK TO effects")
        .map_err(|e| sqlite(tx, e))?;
    // A sign-in has no proven actor; a recent authentication is by the session's own user.
    let entry = |event: &str, details| match kind {
        CeremonyKind::Authenticate => origin.claimed(event, f.user_id, details),
        _ => origin.entry(event, f.user_id, details),
    };
    let unrecorded = match kind {
        CeremonyKind::Authenticate => failure_audit::take(tx, salt, f.user_id, origin.at)?,
        _ => None,
    };
    if unrecorded.is_none()
        && matches!(
            kind,
            CeremonyKind::Authenticate | CeremonyKind::Reauthenticate
        )
    {
        let details = json!({"reason": f.reason.as_str()});
        audit::append(tx, &entry("signin.failed", details))?;
    }
    if let FailReason::CounterRegression { row } = f.reason {
        credentials::flag_regression(tx, row)?;
        let details = json!({"reason": "counter_regression"});
        audit::append(tx, &entry("credential.counter_regression", details))?;
    }
    Ok(unrecorded)
}

/// How the finish transaction ended. It commits in every case, so the ceremony stays consumed.
enum Outcome<T> {
    Done(T),
    /// With why the failure has no audit record, when it has none.
    Failed(FailReason, Option<Unrecorded>),
    /// The store failed inside the savepoint; everything but the deletion was undone.
    StoreFailed(NbmError),
}

/// Everything after the savepoint: the effects, then either their audit rows or the failure's
/// records. Any error leaves the savepoint open for the caller to undo.
fn settle<T>(
    tx: &Transaction,
    kind: CeremonyKind,
    origin: &Origin,
    salt: &[u8; 32],
    outcome: Result<Done<T>, Failure>,
) -> Result<(Outcome<T>, Vec<Staged>), StoreError> {
    match outcome {
        Ok(done) => {
            for entry in &done.audit {
                audit::append(tx, entry)?;
            }
            Ok((Outcome::Done(done.value), done.events))
        }
        Err(f) => {
            let unrecorded = record(tx, kind, &f, origin, salt)?;
            Ok((Outcome::Failed(f.reason, unrecorded), Vec::new()))
        }
    }
}

/// One coalesced line per realm for a finish the store could not serve, then the `503`.
pub(crate) fn unavailable(
    realm: &RealmCtx,
    route: &'static str,
    rid: &RequestId,
    e: &NbmError,
) -> Response {
    realm.logger.emit_coalesced(
        &format!("ceremony_unavailable {}", realm.realm_id),
        Line::new(
            Level::Error,
            "ceremony_unavailable",
            format!(
                "a ceremony finish could not be served: {}: {}",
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

/// Finishes ceremony `ceremony` of `kind`, bound to `bound_hash`, by running `effects` on its
/// row; `route` is the endpoint's template, for the log. `Ok(Err(reason))` is a failed
/// ceremony; the caller answers it with its own uniform copy.
///
/// The ceremony row is consumed whatever happens after it is found: a failure or a store error
/// inside the effects is undone back to the savepoint and the deletion commits. Only a store
/// that cannot commit at all, or an error that ended the whole transaction, keeps the row.
///
/// # Errors
/// `429` when the address has failed too often; `503` when the store fails.
#[allow(clippy::too_many_arguments)]
pub async fn finish<T: Send + 'static>(
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    route: &'static str,
    kind: CeremonyKind,
    ceremony: &str,
    bound_hash: [u8; 32],
    effects: impl FnOnce(&Transaction, TakenRow) -> Result<Result<Done<T>, Failure>, StoreError>
        + Send
        + 'static,
) -> Result<Result<T, FailReason>, Response> {
    let (ip_key, browser_key) = (RateKey::Ip(ip.rate_key()), BrowserKey(bound_hash));
    let levels = Levels {
        ip: (FailureBucket::CeremonyFinishIp, &ip_key),
        browser: &browser_key,
    };
    let hash = ceremony_hash(ceremony);
    // The address's failures refuse only a finish that names no live ceremony of this
    // browser: one that does was bounded when it started, so others failing behind the same
    // address never lock it out.
    let now = realm.clock.now();
    let live = move |tx: &Transaction| ceremonies::is_live(tx, &hash, &bound_hash, kind, now);
    match rate::check_levels_unless(realm, &levels, live).await {
        Ok(Decision::Allowed) => {}
        Ok(Decision::Throttled { retry_after }) => return Err(api::throttled(retry_after)),
        Err(e) => return Err(unavailable(realm, route, rid, &e)),
    }
    let (now, epoch) = (realm.clock.now(), realm.restore_epoch);
    let origin = Origin::new(realm, ip, rid);
    let (logger, salt) = (realm.logger.clone(), realm.rate_salt);
    let write = move |tx: &Transaction| {
        let row = match ceremonies::take(tx, &hash, &bound_hash, kind, now, epoch)? {
            Taken::Missing => return Ok((Outcome::Failed(FailReason::Missing, None), Vec::new())),
            Taken::Expired => return Ok((Outcome::Failed(FailReason::Expired, None), Vec::new())),
            Taken::Live(row) => row,
        };
        tx.execute_batch("SAVEPOINT effects")
            .map_err(|e| sqlite(tx, e))?;
        let settled = effects(tx, row).and_then(|r| settle(tx, kind, &origin, &salt, r));
        let (done, events) = match settled {
            Ok(v) => v,
            // SQLite rolls the whole transaction back on some errors (I/O, a full disk), and
            // with it the savepoint: hand back that error, which nothing can commit past.
            Err(e) if tx.is_autocommit() => return Err(e),
            Err(e) => {
                // A failed rollback leaves the effects in place: hand back their own error,
                // so nothing commits, and log the rollback failure beside it.
                if let Err(r) = tx.execute_batch("ROLLBACK TO effects") {
                    logger.emit(Line::new(
                        Level::Error,
                        "ceremony_rollback_failed",
                        format!("rolling back a failed ceremony's effects failed too: {r}"),
                    ));
                    return Err(e);
                }
                (Outcome::StoreFailed(NbmError::from(e)), Vec::new())
            }
        };
        tx.execute_batch("RELEASE effects")
            .map_err(|e| sqlite(tx, e))?;
        Ok((done, events))
    };
    // A finish may grant access (a new member, a new passkey, an enrolment claimed at
    // sign-in), so it waits for a running admin op as any grant does.
    let outcome = granting_write_with(realm, write).await;
    let failure = match outcome {
        Ok(Outcome::Done(value)) => return Ok(Ok(value)),
        Ok(Outcome::Failed(reason, unrecorded)) => {
            let unaudited = unrecorded
                .map(|u| format!(" (no audit record: {})", u.as_str()))
                .unwrap_or_default();
            realm.logger.emit(
                Line::new(
                    Level::Warn,
                    "ceremony_failed",
                    format!(
                        "a {} ceremony failed: {}{unaudited}",
                        kind.as_str(),
                        reason.as_str()
                    ),
                )
                .route(route)
                .realm(&realm.slug)
                .request_id(rid.0),
            );
            Ok(reason)
        }
        Ok(Outcome::StoreFailed(e)) => Err(e),
        Err(e) => return Err(unavailable(realm, route, rid, &e)),
    };
    // Counted in its own short transaction after the finish commits.
    if let Err(e) = rate::record_levels(realm, &levels).await {
        return Err(unavailable(realm, route, rid, &e));
    }
    match failure {
        Ok(reason) => Ok(Err(reason)),
        Err(e) => Err(unavailable(realm, route, rid, &e)),
    }
}

#[cfg(test)]
#[path = "start_tests.rs"]
mod start_tests;
#[cfg(test)]
#[path = "engine_tests.rs"]
pub(crate) mod tests;

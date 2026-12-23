//! Realm sessions: creation, the live check, the throttled idle touch and the scoped end
//! that takes the session's gate sessions, codes and token families with it. Every function
//! takes the caller's transaction; a malformed row is `StoreError::Tampered`.
use crate::error::StoreError;
use crate::members::{end_session, sql, tampered, user_id};
use nbm_types::{NbmError, Ulid, UserId};
use rusqlite::types::Value;
use rusqlite::{params, types::ToSql, OptionalExtension, Transaction};

/// A session's `last_seen_at` moves at most this often, in seconds.
pub const TOUCH_INTERVAL: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub hash: [u8; 32],
    pub public_sid: Ulid,
    pub user_id: UserId,
    pub now: i64,
    pub idle_seconds: i64,
    pub absolute_seconds: i64,
    pub credential_row: i64,
    pub amr: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Live {
    pub public_sid: Ulid,
    pub user_id: UserId,
    pub auth_time: i64,
    pub credential_row: Option<i64>,
    pub last_seen_at: i64,
    pub absolute_expires_at: i64,
    /// The `amr` claim the session was opened with (see [`amr_for`]).
    pub amr: String,
}

/// The `amr` claim for a passkey: `["hwk","user"]` when the credential is not
/// backup-eligible (bound to one device), otherwise `["swk","user"]` (a synced passkey).
#[must_use]
pub fn amr_for(backup_eligible: bool) -> &'static str {
    if backup_eligible {
        r#"["swk","user"]"#
    } else {
        r#"["hwk","user"]"#
    }
}

fn plus(now: i64, seconds: i64) -> Result<i64, StoreError> {
    now.checked_add(seconds).ok_or_else(|| {
        StoreError::Refused(NbmError::invalid(
            "A session lifetime overflowed.",
            "Report this: the service computed an impossible session lifetime.",
        ))
    })
}

/// Inserts a session; `auth_time`, `last_seen_at` and `created_at` are all `now`.
///
/// # Errors
/// `Refused` if a lifetime overflows; `Sqlite` on failure.
pub fn create(tx: &Transaction, s: &NewSession) -> Result<(), StoreError> {
    let idle = plus(s.now, s.idle_seconds)?;
    let absolute = plus(s.now, s.absolute_seconds)?;
    tx.execute(
        "INSERT INTO sessions (session_hash, public_sid, user_id, created_at, last_seen_at, \
         idle_expires_at, absolute_expires_at, auth_time, credential_id, amr) \
         VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?4, ?7, ?8)",
        params![
            s.hash.as_slice(),
            s.public_sid.to_string(),
            s.user_id.to_string(),
            s.now,
            idle,
            absolute,
            s.credential_row,
            s.amr
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// The session behind `hash` if it is not ended or expired, was created at or after the
/// restore epoch, its user is active and its passkey still exists (as the gate's lookup).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn live(
    tx: &Transaction,
    hash: &[u8; 32],
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<Live>, StoreError> {
    let raw = tx
        .query_row(
            "SELECT s.public_sid, s.user_id, s.auth_time, s.credential_id, s.last_seen_at, \
             s.absolute_expires_at, s.amr \
             FROM sessions s JOIN users u ON u.user_id = s.user_id \
             WHERE s.session_hash = ?1 AND s.ended_at IS NULL AND ?2 < s.idle_expires_at \
             AND ?2 < s.absolute_expires_at AND (?3 IS NULL OR s.created_at >= ?3) \
             AND u.state = 'active' AND EXISTS (SELECT 1 FROM credentials c \
             WHERE c.id = s.credential_id AND c.user_id = s.user_id)",
            params![hash.as_slice(), now, restore_epoch],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(
        |(sid, user, auth_time, credential_row, last_seen_at, absolute_expires_at, amr)| {
            Ok(Live {
                public_sid: Ulid::parse(&sid)
                    .map_err(|_| tampered("sessions", &sid, "the public id does not parse"))?,
                user_id: user_id("sessions", &sid, &user)?,
                auth_time,
                credential_row,
                last_seen_at,
                absolute_expires_at,
                amr,
            })
        },
    )
    .transpose()
}

/// The hash of the session with public id `sid`, under the same liveness rule as [`live`].
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the stored hash is not 32 bytes.
pub fn live_by_sid(
    tx: &Transaction,
    sid: &Ulid,
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<[u8; 32]>, StoreError> {
    let sid = sid.to_string();
    let raw: Option<Vec<u8>> = tx
        .query_row(
            "SELECT s.session_hash FROM sessions s JOIN users u ON u.user_id = s.user_id \
             WHERE s.public_sid = ?1 AND s.ended_at IS NULL AND ?2 < s.idle_expires_at \
             AND ?2 < s.absolute_expires_at AND (?3 IS NULL OR s.created_at >= ?3) \
             AND u.state = 'active' AND EXISTS (SELECT 1 FROM credentials c \
             WHERE c.id = s.credential_id AND c.user_id = s.user_id)",
            params![sid, now, restore_epoch],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|h| {
        <[u8; 32]>::try_from(h.as_slice())
            .map_err(|_| tampered("sessions", &sid, "the session hash is not 32 bytes"))
    })
    .transpose()
}

/// Whether `hash` names a session that would be live but for its user no longer being active
/// (one a disable did not end, spec §7 "re-checks on use").
///
/// # Errors
/// `Sqlite` on failure.
pub fn held_by_inactive(
    tx: &Transaction,
    hash: &[u8; 32],
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM sessions s JOIN users u ON u.user_id = s.user_id \
         WHERE s.session_hash = ?1 AND s.ended_at IS NULL AND ?2 < s.idle_expires_at \
         AND ?2 < s.absolute_expires_at AND (?3 IS NULL OR s.created_at >= ?3) \
         AND u.state != 'active')",
        params![hash.as_slice(), now, restore_epoch],
        |r| r.get(0),
    )
    .map_err(|e| sql(tx, e))
}

/// Moves a live session's idle expiry to `now + idle_seconds`, at most once per
/// [`TOUCH_INTERVAL`]. An expired or ended session never moves. Returns whether it moved.
///
/// # Errors
/// `Refused` if the lifetime overflows; `Sqlite` on failure.
pub fn touch(
    tx: &Transaction,
    hash: &[u8; 32],
    now: i64,
    idle_seconds: i64,
) -> Result<bool, StoreError> {
    let idle = plus(now, idle_seconds)?;
    let n = tx
        .execute(
            "UPDATE sessions SET last_seen_at = ?2, idle_expires_at = ?3 \
             WHERE session_hash = ?1 AND ended_at IS NULL AND last_seen_at <= ?2 - ?4 \
             AND ?2 < idle_expires_at AND ?2 < absolute_expires_at",
            params![hash.as_slice(), now, idle, TOUCH_INTERVAL],
        )
        .map_err(|e| sql(tx, e))?;
    Ok(n == 1)
}

/// Brings every open session within the realm's session lifetime: an idle expiry past
/// `last_seen_at + idle_seconds` and an absolute expiry past `created_at + absolute_seconds`
/// move in to those. Expiries already within it are untouched, so it only ever shortens and
/// is safe to repeat. Returns how many sessions moved.
///
/// # Errors
/// `Sqlite` on failure.
pub fn fit_to_lifetime(
    tx: &Transaction,
    idle_seconds: i64,
    absolute_seconds: i64,
) -> Result<usize, StoreError> {
    tx.execute(
        "UPDATE sessions SET \
         idle_expires_at = MIN(idle_expires_at, last_seen_at + ?1), \
         absolute_expires_at = MIN(absolute_expires_at, created_at + ?2) \
         WHERE ended_at IS NULL AND (idle_expires_at > last_seen_at + ?1 \
         OR absolute_expires_at > created_at + ?2)",
        params![idle_seconds, absolute_seconds],
    )
    .map_err(|e| sql(tx, e))
}

/// Stamps a live session's `auth_time` and `amr` after a fresh re-authentication: both describe
/// the ceremony just completed. The session's credential binding is untouched.
///
/// # Errors
/// `Refused` if the session is missing or ended; `Sqlite` on failure.
pub fn set_auth_time(
    tx: &Transaction,
    hash: &[u8; 32],
    now: i64,
    amr: &str,
) -> Result<(), StoreError> {
    let n = tx
        .execute(
            "UPDATE sessions SET auth_time = ?2, amr = ?3 WHERE session_hash = ?1 AND ended_at IS NULL",
            params![hash.as_slice(), now, amr],
        )
        .map_err(|e| sql(tx, e))?;
    if n == 1 {
        Ok(())
    } else {
        Err(StoreError::Refused(
            NbmError::invalid("This session has ended.", "Sign in again to continue.")
                .at("session"),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    SignedOut,
    SignoutEverywhere,
    CredentialRemoved,
    Superseded,
}

impl EndReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignedOut => "signed_out",
            Self::SignoutEverywhere => "signout_everywhere",
            Self::CredentialRemoved => "credential_removed",
            Self::Superseded => "superseded",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum EndScope<'a> {
    Session(&'a [u8; 32]),
    Credential { user: &'a UserId, row: i64 },
    User(&'a UserId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub sids: Vec<Ulid>,
    pub families_revoked: u64,
}

/// Ends the live sessions in `scope` (with their gate sessions and codes) and revokes
/// token families: a session's non-offline families, every family a removed passkey
/// issued together with the non-offline families of the sessions it ends, or every family of
/// the user.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn end(
    tx: &Transaction,
    scope: EndScope,
    reason: EndReason,
    now: i64,
) -> Result<Ended, StoreError> {
    let (sessions_where, families_where, named): (&str, &str, Vec<(&str, Value)>) = match scope {
        EndScope::Session(h) => (
            "session_hash = :hash",
            "session_hash = :hash AND offline = 0",
            vec![(":hash", Value::Blob(h.to_vec()))],
        ),
        EndScope::Credential { user, row } => (
            "user_id = :user AND credential_id = :row",
            "user_id = :user AND (credential_id = :row OR (offline = 0 AND session_hash IN \
             (SELECT session_hash FROM sessions WHERE user_id = :user AND credential_id = :row)))",
            vec![
                (":user", Value::Text(user.to_string())),
                (":row", Value::Integer(row)),
            ],
        ),
        EndScope::User(user) => (
            "user_id = :user",
            "user_id = :user",
            vec![(":user", Value::Text(user.to_string()))],
        ),
    };
    let mut args: Vec<(&str, &dyn ToSql)> = Vec::new();
    for (k, v) in &named {
        args.push((k, v));
    }
    let mut stmt = tx
        .prepare(&format!(
            "SELECT public_sid FROM sessions WHERE {sessions_where} AND ended_at IS NULL \
             ORDER BY public_sid"
        ))
        .map_err(|e| sql(tx, e))?;
    let raw = stmt
        .query_map(args.as_slice(), |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql(tx, e))?;
    drop(stmt);
    let mut sids = Vec::with_capacity(raw.len());
    for sid in &raw {
        end_session(tx, sid, reason.as_str(), now)?;
        sids.push(
            Ulid::parse(sid)
                .map_err(|_| tampered("sessions", sid, "the public id does not parse"))?,
        );
    }
    let now_v = Value::Integer(now);
    let reason_v = Value::Text(reason.as_str().into());
    args.push((":now", &now_v));
    args.push((":reason", &reason_v));
    let revoked = tx
        .execute(
            &format!(
                "UPDATE families SET revoked_at = :now, revoke_reason = :reason \
                 WHERE {families_where} AND revoked_at IS NULL"
            ),
            args.as_slice(),
        )
        .map_err(|e| sql(tx, e))?;
    let families_revoked =
        u64::try_from(revoked).map_err(|_| tampered("families", "-", "a count is negative"))?;
    Ok(Ended {
        sids,
        families_revoked,
    })
}

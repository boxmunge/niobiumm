//! Refresh-token rotation (contract §4.4): the lookup, the conditional rotation and its undo,
//! and the re-checks a refresh or a bearer token needs (credential, session origin, live
//! family). Only SHA-256 hashes of refresh tokens are stored.
use crate::error::StoreError;
use crate::members::{flag, sql, tampered, user_id};
use nbm_types::{ClientId, NbmError, Ulid, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshRow {
    pub family_id: Ulid,
    pub public_gid: Ulid,
    pub client_id: ClientId,
    pub user_id: UserId,
    pub session_hash: [u8; 32],
    pub credential_row: Option<i64>,
    pub offline: bool,
    pub scope: String,
    pub idle_expires_at: i64,
    pub absolute_expires_at: i64,
    pub revoked: bool,
    pub used: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOrigin {
    pub public_sid: Ulid,
    pub auth_time: i64,
    pub amr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveFamily {
    pub client_id: ClientId,
    pub user_id: UserId,
    pub session_hash: [u8; 32],
    pub offline: bool,
    pub credential_row: Option<i64>,
}

fn ulid(table: &str, id: &str, s: &str) -> Result<Ulid, StoreError> {
    Ulid::parse(s).map_err(|_| tampered(table, id, "an id does not parse"))
}

fn client(id: &str, s: &str) -> Result<ClientId, StoreError> {
    ClientId::parse(s).map_err(|_| tampered("families", id, "a client id does not parse"))
}

fn hash32(table: &str, id: &str, b: &[u8]) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(b).map_err(|_| tampered(table, id, "a hash is not 32 bytes"))
}

/// The token behind `token_hash` and its family. `None` when unknown, or when the family or
/// the token was created before the restore epoch.
///
/// Applies no other check: whether the family is revoked or expired, whether its user is
/// active and whether its session is live are the caller's checks (expiry and revocation, the member's state, the session).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn find(
    tx: &Transaction,
    token_hash: &[u8; 32],
    restore_epoch: Option<i64>,
) -> Result<Option<RefreshRow>, StoreError> {
    let raw = tx
        .query_row(
            "SELECT f.family_id, f.public_gid, f.client_id, f.user_id, f.session_hash, \
             f.credential_id, f.offline, f.scope, f.idle_expires_at, f.absolute_expires_at, \
             f.revoked_at IS NOT NULL, t.used_at IS NOT NULL \
             FROM refresh_tokens t JOIN families f ON f.family_id = t.family_id \
             WHERE t.token_hash = ?1 \
             AND (?2 IS NULL OR (f.created_at >= ?2 AND t.created_at >= ?2))",
            params![token_hash.as_slice(), restore_epoch],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                    (r.get::<_, i64>(8)?, r.get::<_, i64>(9)?),
                    (r.get::<_, bool>(10)?, r.get::<_, bool>(11)?),
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    let Some((fid, gid, cid, user, session, credential_row, offline, scope, life, state)) = raw
    else {
        return Ok(None);
    };
    Ok(Some(RefreshRow {
        family_id: ulid("families", &fid, &fid)?,
        public_gid: ulid("families", &fid, &gid)?,
        client_id: client(&fid, &cid)?,
        user_id: user_id("families", &fid, &user)?,
        session_hash: hash32("families", &fid, &session)?,
        credential_row,
        offline: flag("families", &fid, offline)?,
        scope,
        idle_expires_at: life.0,
        absolute_expires_at: life.1,
        revoked: state.0,
        used: state.1,
    }))
}

/// How long (seconds) a used refresh token is kept after its rotation. Presenting it again
/// within this window revokes its family as reuse; after it, the token is gone and is refused
/// as an unknown token (`invalid_grant`), and the family carries on.
pub const USED_TOKEN_KEPT_SECS: i64 = 86_400;

/// The most of a family's oldest tokens one rotation looks at for removal. More than one, so
/// a family that built up a long tail before trimming applied shrinks with each rotation.
const TRIM_LOOK_AT: i64 = 16;

/// Rotates `old` to `new` in `family_id`: marks `old` used only if it was unused, inserts
/// `new` with `old` as its parent, and for an offline family moves its idle expiry to
/// `offline_idle_until`. Returns `false`, having written nothing, when `old` was already used
/// (a concurrent use won).
///
/// It also removes the family's used tokens rotated more than [`USED_TOKEN_KEPT_SECS`] ago,
/// looking only at its oldest few, so a family's rows stay bounded by its recent refresh rate
/// and each rotation's cost stays flat.
///
/// # Errors
/// `Sqlite` on failure; `Refused` (the transaction rolls back) if `offline_idle_until` is
/// given for a family that is not offline.
pub fn rotate(
    tx: &Transaction,
    old: &[u8; 32],
    new: &[u8; 32],
    family_id: &Ulid,
    now: i64,
    offline_idle_until: Option<i64>,
) -> Result<bool, StoreError> {
    let fid = family_id.to_string();
    let marked = tx
        .execute(
            "UPDATE refresh_tokens SET used_at = ?1 \
             WHERE token_hash = ?2 AND family_id = ?3 AND used_at IS NULL",
            params![now, old.as_slice(), fid],
        )
        .map_err(|e| sql(tx, e))?;
    if marked != 1 {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO refresh_tokens (token_hash, family_id, parent_hash, used_at, created_at) \
         VALUES (?1, ?2, ?3, NULL, ?4)",
        params![new.as_slice(), fid, old.as_slice(), now],
    )
    .map_err(|e| sql(tx, e))?;
    // A family's tokens are inserted in rotation order, so its lowest rowids are its oldest
    // and their `used_at` never decreases: the inner LIMIT reads a few index entries at most.
    tx.execute(
        "DELETE FROM refresh_tokens WHERE rowid IN (SELECT rowid FROM \
         (SELECT rowid, used_at FROM refresh_tokens WHERE family_id = ?1 \
          ORDER BY rowid LIMIT ?3) WHERE used_at < ?2)",
        params![fid, now.saturating_sub(USED_TOKEN_KEPT_SECS), TRIM_LOOK_AT],
    )
    .map_err(|e| sql(tx, e))?;
    if let Some(idle) = offline_idle_until {
        let moved = tx
            .execute(
                "UPDATE families SET idle_expires_at = ?1 WHERE family_id = ?2 AND offline = 1",
                params![idle, fid],
            )
            .map_err(|e| sql(tx, e))?;
        if moved != 1 {
            return Err(StoreError::Refused(NbmError::invalid(
                "Only an offline token family has its own idle expiry.",
                "Report this: the service tried to extend a session-bound token family.",
            )));
        }
    }
    Ok(true)
}

/// Undoes a committed rotation whose tokens were never delivered: deletes `new` and
/// clears `old`'s `used_at`. Applies, and returns `true`, only when `new` is still unused and
/// `old`'s child, `old` is used, and the family is not revoked; otherwise writes nothing.
///
/// # Errors
/// `Sqlite` on failure.
pub fn undo_rotation(
    tx: &Transaction,
    old: &[u8; 32],
    new: &[u8; 32],
    family_id: &Ulid,
) -> Result<bool, StoreError> {
    let fid = family_id.to_string();
    let applies: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM families WHERE family_id = ?1 AND revoked_at IS NULL) \
             AND EXISTS (SELECT 1 FROM refresh_tokens WHERE token_hash = ?2 AND family_id = ?1 \
               AND parent_hash = ?3 AND used_at IS NULL) \
             AND EXISTS (SELECT 1 FROM refresh_tokens WHERE token_hash = ?3 AND family_id = ?1 \
               AND used_at IS NOT NULL)",
            params![fid, new.as_slice(), old.as_slice()],
            |r| r.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    if !applies {
        return Ok(false);
    }
    tx.execute(
        "DELETE FROM refresh_tokens WHERE token_hash = ?1",
        [new.as_slice()],
    )
    .map_err(|e| sql(tx, e))?;
    tx.execute(
        "UPDATE refresh_tokens SET used_at = NULL WHERE token_hash = ?1",
        [old.as_slice()],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(true)
}

/// Whether credential row `row` still exists and belongs to `user`.
///
/// # Errors
/// `Sqlite` on failure.
pub fn credential_alive(tx: &Transaction, user: &UserId, row: i64) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM credentials WHERE id = ?1 AND user_id = ?2)",
        params![row, user.to_string()],
        |r| r.get(0),
    )
    .map_err(|e| sql(tx, e))
}

/// The public sid, `auth_time` and `amr` of the session behind `session_hash`, whether or not
/// it has ended (a family outlives its session).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the sid does not parse.
pub fn session_origin(
    tx: &Transaction,
    session_hash: &[u8; 32],
) -> Result<Option<SessionOrigin>, StoreError> {
    let raw = tx
        .query_row(
            "SELECT public_sid, auth_time, amr FROM sessions WHERE session_hash = ?1",
            [session_hash.as_slice()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(sid, auth_time, amr)| {
        Ok(SessionOrigin {
            public_sid: ulid("sessions", &sid, &sid)?,
            auth_time,
            amr,
        })
    })
    .transpose()
}

/// The family `gid` if it is live: not revoked, created at or after the restore epoch, and,
/// if offline, before both its idle and absolute expiry. A session-bound family's liveness
/// beyond this is its session's (`sessions::live`).
///
/// Checks neither the user's state nor the session: the caller must check that the user is
/// active and, for a session-bound family, that `sessions::live` finds its session.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn live_family(
    tx: &Transaction,
    gid: &Ulid,
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<LiveFamily>, StoreError> {
    let gid = gid.to_string();
    let raw = tx
        .query_row(
            "SELECT client_id, user_id, session_hash, offline, credential_id FROM families \
             WHERE public_gid = ?1 AND revoked_at IS NULL \
             AND (?3 IS NULL OR created_at >= ?3) \
             AND (offline = 0 OR (?2 < idle_expires_at AND ?2 < absolute_expires_at))",
            params![gid, now, restore_epoch],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(cid, user, session, offline, credential_row)| {
        Ok(LiveFamily {
            client_id: client(&gid, &cid)?,
            user_id: user_id("families", &gid, &user)?,
            session_hash: hash32("families", &gid, &session)?,
            offline: flag("families", &gid, offline)?,
            credential_row,
        })
    })
    .transpose()
}

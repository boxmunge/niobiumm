//! Refresh-token families: the first token of a family, and the lookups a token response
//! needs. Only SHA-256 hashes of refresh tokens are stored.
use crate::error::StoreError;
use crate::members::{self, sql, tampered};
use crate::refresh::{family_text, insert_first, FamilyKey};
use nbm_types::{ClientId, RoleName, Ulid, UserId};
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::BTreeSet;

/// An offline family's idle lifetime: 30 days.
pub const OFFLINE_IDLE: i64 = 2_592_000;
/// An offline family's absolute lifetime: 90 days.
pub const OFFLINE_ABSOLUTE: i64 = 7_776_000;

/// The most working refresh families one member holds for one client. A code exchange past
/// it removes their least recently used, so what a member holds, and what ending it all
/// costs, stays bounded however often an app exchanges codes.
pub const MAX_LIVE_FAMILIES_PER_CLIENT: i64 = 128;

/// The most older families one exchange ends, so its transaction stays small even for a
/// member who held more than the limit before it applied; later exchanges end the rest.
const MAX_SUPERSEDED_PER_GRANT: i64 = 16;

/// Removes `user`'s least recently used working families for `client` (not revoked, neither
/// expiry passed) beyond the newest `MAX_LIVE_FAMILIES_PER_CLIENT - 1`, at most
/// `MAX_SUPERSEDED_PER_GRANT` of them, with their tokens, before one more is created. Returns
/// how many it removed.
///
/// A family's last use is its latest rotation (the `used_at` of its previous token), or its
/// creation before its first refresh, for offline and session-bound families alike. A removed
/// family's tokens are refused as unknown (`invalid_grant`), as a revoked family's are;
/// nothing needs its row, so it is deleted at once rather than kept for the purge.
///
/// # Errors
/// `Sqlite` on failure.
pub fn supersede_past_limit(
    tx: &Transaction,
    user: &UserId,
    client: &ClientId,
    now: i64,
) -> Result<u64, StoreError> {
    // The ranking reads the tokens, so the rows are picked once, before anything is deleted.
    let pick = "SELECT family_id FROM families f WHERE user_id = ?1 AND client_id = ?2 \
                AND revoked_at IS NULL AND ?3 < idle_expires_at AND ?3 < absolute_expires_at \
                ORDER BY COALESCE((SELECT MAX(used_at) FROM refresh_tokens t \
                WHERE t.family_id = f.family_id), created_at) DESC, \
                created_at DESC, family_id DESC LIMIT ?4 OFFSET ?5";
    let user_s = user.to_string();
    let picked = {
        let mut st = tx.prepare(pick).map_err(|e| sql(tx, e))?;
        let rows = st
            .query_map(
                params![
                    user_s,
                    client.to_string(),
                    now,
                    MAX_SUPERSEDED_PER_GRANT,
                    MAX_LIVE_FAMILIES_PER_CLIENT.saturating_sub(1),
                ],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| sql(tx, e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| sql(tx, e))?
    };
    for fid in &picked {
        tx.execute("DELETE FROM refresh_tokens WHERE family_id = ?1", [fid])
            .map_err(|e| sql(tx, e))?;
        tx.execute("DELETE FROM families WHERE family_id = ?1", [fid])
            .map_err(|e| sql(tx, e))?;
    }
    u64::try_from(picked.len()).map_err(|_| tampered("families", &user_s, "a count overflows"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFamily {
    /// The SHA-256 of the secret id the family's tokens carry.
    pub family: FamilyKey,
    pub public_gid: Ulid,
    pub client_id: ClientId,
    pub user_id: UserId,
    pub session_hash: [u8; 32],
    /// The session's credential row: always bound.
    pub credential_row: i64,
    pub offline: bool,
    pub scope: String,
    pub now: i64,
    /// The session's absolute expiry; a session-bound family's idle and absolute expiry.
    pub session_absolute: i64,
}

/// Inserts the family and its first refresh token (generation 0, no parent, unused). An offline family
/// lives `OFFLINE_IDLE` idle and `OFFLINE_ABSOLUTE` absolute from `now`; a session-bound one
/// ends with its session.
///
/// # Errors
/// `Sqlite` on failure. A lifetime that would overflow saturates; this never returns `Refused`.
pub fn create_first(
    tx: &Transaction,
    f: &NewFamily,
    refresh_hash: &[u8; 32],
) -> Result<(), StoreError> {
    let fid = family_text(&f.family);
    let (idle, absolute) = if f.offline {
        (
            f.now.saturating_add(OFFLINE_IDLE),
            f.now.saturating_add(OFFLINE_ABSOLUTE),
        )
    } else {
        (f.session_absolute, f.session_absolute)
    };
    tx.execute(
        "INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, \
         credential_id, offline, scope, created_at, idle_expires_at, absolute_expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            fid,
            f.public_gid.to_string(),
            f.client_id.to_string(),
            f.user_id.to_string(),
            f.session_hash.as_slice(),
            f.credential_row,
            i64::from(f.offline),
            f.scope,
            f.now,
            idle,
            absolute,
        ],
    )
    .map_err(|e| sql(tx, e))?;
    insert_first(tx, &fid, refresh_hash)
}

/// The roles a token carries: the user's roles that the client allows and the realm has
/// active, sorted.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a stored role does not parse.
pub fn token_roles(
    tx: &Transaction,
    user: &UserId,
    allowed: &[RoleName],
    active: &[RoleName],
) -> Result<Vec<RoleName>, StoreError> {
    let mut stmt = tx
        .prepare("SELECT role FROM user_roles WHERE user_id = ?1")
        .map_err(|e| sql(tx, e))?;
    let held = stmt
        .query_map([user.to_string()], |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?;
    let mut out = BTreeSet::new();
    for name in held {
        let name = name.map_err(|e| sql(tx, e))?;
        let role = RoleName::parse(&name).map_err(|_| {
            tampered(
                "user_roles",
                &user.to_string(),
                "a role name does not parse",
            )
        })?;
        if allowed.contains(&role) && active.contains(&role) {
            out.insert(role);
        }
    }
    Ok(out.into_iter().collect())
}

/// The user's display name, `None` for an unknown user.
///
/// # Errors
/// `Sqlite` on failure.
pub fn display_name(tx: &Transaction, user: &UserId) -> Result<Option<String>, StoreError> {
    let id = user.to_string();
    let name: Option<String> = tx
        .query_row(
            &format!(
                "SELECT {} FROM users WHERE user_id = ?1",
                members::DISPLAY_NAME_SQL
            ),
            [&id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    Ok(name.map(|n| members::shown_display_name(&n)))
}

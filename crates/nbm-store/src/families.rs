//! Refresh-token families: the first token of a family, and the lookups a token response
//! needs. Only SHA-256 hashes of refresh tokens are stored.
use crate::error::StoreError;
use crate::members::{self, sql, tampered};
use nbm_types::{ClientId, RoleName, Ulid, UserId};
use rusqlite::{params, OptionalExtension, Transaction};
use std::collections::BTreeSet;

/// An offline family's idle lifetime: 30 days.
pub const OFFLINE_IDLE: i64 = 2_592_000;
/// An offline family's absolute lifetime: 90 days.
pub const OFFLINE_ABSOLUTE: i64 = 7_776_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFamily {
    pub family_id: Ulid,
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

/// Inserts the family and its first refresh token (no parent, unused). An offline family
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
            f.family_id.to_string(),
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
    tx.execute(
        "INSERT INTO refresh_tokens (token_hash, family_id, parent_hash, used_at, created_at) \
         VALUES (?1, ?2, NULL, NULL, ?3)",
        params![refresh_hash.as_slice(), f.family_id.to_string(), f.now],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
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
/// `Sqlite` on failure; `Tampered` when the stored name breaks the text rule.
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
    name.map(|n| members::checked_display_name("users", &id, n))
        .transpose()
}

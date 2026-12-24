//! Member primitives: the reads and writes behind the admin socket's member ops and the
//! front's admin page. Every function takes the caller's transaction, so each op's reads
//! and writes commit or roll back together, and all member SQL lives here.
//!
//! Every read validates what it returns: ids parse, `roles` is a JSON array of role names,
//! `state` is a known value and counts are not negative. A violation is
//! `StoreError::Tampered("<table> row <id>: <what>")`.
//!
//! `MemberRow::last_sign_in_at` is the latest `credentials.last_used_at` over the user's
//! credentials, or `None` when there are none or none was ever used. Whatever completes a
//! sign-in must stamp `credentials.last_used_at` for the credential used.
use crate::error::StoreError;
use nbm_types::{canonical_json, InviteId, RoleName, UserId};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserState {
    Active,
    Disabled,
}

impl UserState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFacts {
    pub display_name: String,
    pub state: UserState,
    pub realm_admin: bool,
    pub passkeys: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    pub user_id: UserId,
    pub display_name: String,
    pub state: UserState,
    pub roles: Vec<RoleName>,
    pub realm_admin: bool,
    pub passkeys: u64,
    pub last_sign_in_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvite {
    pub invite_id: InviteId,
    pub roles: Vec<RoleName>,
    pub realm_admin: bool,
    pub expires_at: i64,
    pub for_user_id: Option<UserId>,
}

/// An invite to insert; this is also the intent `rows` payload, with `token_hash` as 64
/// lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewInvite {
    pub invite_id: InviteId,
    #[serde(with = "hex32")]
    pub token_hash: [u8; 32],
    pub roles: Vec<RoleName>,
    pub realm_admin: bool,
    pub name_hint: Option<String>,
    pub for_user_id: Option<UserId>,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
}

mod hex32 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    pub fn serialize<S: Serializer>(h: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        let mut out = String::with_capacity(64);
        for b in h {
            out.push_str(&format!("{b:02x}"));
        }
        s.serialize_str(&out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let bad = || D::Error::custom("token_hash must be 64 lowercase hex characters");
        if s.len() != 64 {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        for (slot, pair) in out.iter_mut().zip(s.as_bytes().chunks(2)) {
            let digit = |c: &u8| {
                DIGITS
                    .iter()
                    .position(|d| d == c)
                    .and_then(|p| u8::try_from(p).ok())
            };
            match pair {
                [h, l] => {
                    let (h, l) = digit(h).zip(digit(l)).ok_or_else(bad)?;
                    *slot = (h << 4) | l;
                }
                _ => return Err(bad()),
            }
        }
        Ok(out)
    }
}

pub(crate) fn sql(tx: &Transaction, e: rusqlite::Error) -> StoreError {
    StoreError::sqlite(tx, e)
}

pub(crate) fn tampered(table: &str, id: &str, what: &str) -> StoreError {
    StoreError::Tampered(format!("{table} row {id}: {what}"))
}

pub(crate) fn count(table: &str, id: &str, n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| tampered(table, id, "a count is negative"))
}

pub(crate) fn flag(table: &str, id: &str, n: i64) -> Result<bool, StoreError> {
    match n {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(tampered(table, id, "a flag is neither 0 nor 1")),
    }
}

pub(crate) fn state(table: &str, id: &str, s: &str) -> Result<UserState, StoreError> {
    match s {
        "active" => Ok(UserState::Active),
        "disabled" => Ok(UserState::Disabled),
        _ => Err(tampered(table, id, "state is not active or disabled")),
    }
}

pub(crate) fn user_id(table: &str, id: &str, s: &str) -> Result<UserId, StoreError> {
    UserId::parse(s).map_err(|_| tampered(table, id, "a user id does not parse"))
}

/// The SQL that reads `users.display_name` bounded: its first 257 characters, far over the
/// 64 the text rule allows, so a long stored name is never held whole in memory. Pair it
/// with [`shown_display_name`].
pub(crate) const DISPLAY_NAME_SQL: &str = "substr(display_name, 1, 257)";

/// Characters read of a stored id (one more than an invite id's 30) and of a role name (one
/// more than 64): a longer value is read cut short, fails to parse and is refused.
pub(crate) const ID_READ: u32 = 31;
pub(crate) const ROLE_READ: u32 = 65;

/// The SQL that reads `col` bounded to its first `n` characters.
pub(crate) fn bounded(col: &str, n: u32) -> String {
    format!("substr({col}, 1, {n})")
}

/// What a stored display name with nothing visible to show reads as.
pub const NAME_NOT_SHOWN: &str = "(name not shown)";

/// A stored display name as it is shown and put in tokens. The text rule applies when a name
/// is written; a name stored before today's rule is shown without its control and layout
/// characters, cut to 64 characters, and never refused.
pub(crate) fn shown_display_name(s: &str) -> String {
    nbm_types::shown_text(s, 64).unwrap_or_else(|| NAME_NOT_SHOWN.to_owned())
}

pub(crate) fn role(table: &str, id: &str, s: &str) -> Result<RoleName, StoreError> {
    RoleName::parse(s).map_err(|_| tampered(table, id, "a role name does not parse"))
}

pub(crate) fn invite_roles(id: &str, text: &str) -> Result<Vec<RoleName>, StoreError> {
    let names: Vec<String> = serde_json::from_str(text)
        .map_err(|_| tampered("invites", id, "roles is not a JSON array of role names"))?;
    names.iter().map(|n| role("invites", id, n)).collect()
}

/// A user's display name, state, admin flag and passkey count; `None` if there is no such
/// user.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn user_facts(tx: &Transaction, user: &UserId) -> Result<Option<UserFacts>, StoreError> {
    let id = user.to_string();
    let raw = tx
        .query_row(
            &format!(
                "SELECT {DISPLAY_NAME_SQL}, state, realm_admin, \
                 (SELECT COUNT(*) FROM credentials WHERE user_id = ?1) FROM users WHERE user_id = ?1"
            ),
            [&id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(display_name, st, admin, passkeys)| {
        Ok(UserFacts {
            display_name: shown_display_name(&display_name),
            state: state("users", &id, &st)?,
            realm_admin: flag("users", &id, admin)?,
            passkeys: count("users", &id, passkeys)?,
        })
    })
    .transpose()
}

fn admins(tx: &Transaction, user: &UserId, signable: bool) -> Result<u64, StoreError> {
    let id = user.to_string();
    let n: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM users u WHERE u.state = 'active' AND u.realm_admin = 1 \
             AND u.user_id != ?1 AND (?2 = 0 OR EXISTS \
             (SELECT 1 FROM credentials c WHERE c.user_id = u.user_id))",
            params![id, i64::from(signable)],
            |r| r.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    count("users", &id, n)
}

/// Active realm admins other than `user`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a count is out of range.
pub fn other_active_admins(tx: &Transaction, user: &UserId) -> Result<u64, StoreError> {
    admins(tx, user, false)
}

/// Active realm admins other than `user` who hold at least one passkey.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a count is out of range.
pub fn other_signable_admins(tx: &Transaction, user: &UserId) -> Result<u64, StoreError> {
    admins(tx, user, true)
}

/// Every member, oldest first, with sorted roles, passkey count and last sign-in.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if any row is malformed.
pub fn list_members(tx: &Transaction) -> Result<Vec<MemberRow>, StoreError> {
    let mut roles: BTreeMap<UserId, Vec<RoleName>> = BTreeMap::new();
    let mut stmt = tx
        .prepare(&format!(
            "SELECT {}, {} FROM user_roles r JOIN users u ON u.user_id = r.user_id \
             ORDER BY r.user_id, r.role",
            bounded("r.user_id", ID_READ),
            bounded("r.role", ROLE_READ)
        ))
        .map_err(|e| sql(tx, e))?;
    let pairs = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| sql(tx, e))?;
    for p in pairs {
        let (uid, name) = p.map_err(|e| sql(tx, e))?;
        let parsed = role("user_roles", &uid, &name)?;
        roles
            .entry(user_id("user_roles", &uid, &uid)?)
            .or_default()
            .push(parsed);
    }
    let mut stmt = tx
        .prepare(&format!(
            "SELECT {}, {DISPLAY_NAME_SQL}, u.state, u.realm_admin, u.created_at, \
             (SELECT COUNT(*) FROM credentials c WHERE c.user_id = u.user_id), \
             (SELECT MAX(c.last_used_at) FROM credentials c WHERE c.user_id = u.user_id) \
             FROM users u ORDER BY u.created_at, u.user_id",
            bounded("u.user_id", ID_READ)
        ))
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })
        .map_err(|e| sql(tx, e))?;
    let mut out = Vec::new();
    for row in rows {
        let (id, display_name, st, admin, created_at, passkeys, last) =
            row.map_err(|e| sql(tx, e))?;
        let user = user_id("users", &id, &id)?;
        out.push(MemberRow {
            roles: roles.remove(&user).unwrap_or_default(),
            user_id: user,
            display_name: shown_display_name(&display_name),
            state: state("users", &id, &st)?,
            realm_admin: flag("users", &id, admin)?,
            passkeys: count("users", &id, passkeys)?,
            last_sign_in_at: last,
            created_at,
        });
    }
    Ok(out)
}

/// How many rows [`list_members`] and [`pending_invites`] at `now` would return together.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a count is out of range.
pub fn listing_size(tx: &Transaction, now: i64) -> Result<u64, StoreError> {
    let n: i64 = tx
        .query_row(
            "SELECT (SELECT count(rowid) FROM users) + (SELECT COUNT(*) FROM invites \
             WHERE consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?1 \
             AND client_id IS NULL)",
            [now],
            |r| r.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    count("users", "*", n)
}

/// How many role assignments [`list_members`] would read.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a count is out of range.
pub fn listing_role_rows(tx: &Transaction) -> Result<u64, StoreError> {
    let n: i64 = tx
        .query_row(
            "SELECT count(*) FROM user_roles r JOIN users u ON u.user_id = r.user_id",
            [],
            |r| r.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    count("user_roles", "*", n)
}

/// Invites neither consumed, voided nor expired at `now`, oldest first.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if any row is malformed.
pub fn pending_invites(tx: &Transaction, now: i64) -> Result<Vec<PendingInvite>, StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT invite_id, roles, realm_admin, expires_at, for_user_id FROM invites \
             WHERE consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?1 \
             AND client_id IS NULL ORDER BY created_at, invite_id",
        )
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([now], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })
        .map_err(|e| sql(tx, e))?;
    let mut out = Vec::new();
    for row in rows {
        let (id, roles, admin, expires_at, for_user) = row.map_err(|e| sql(tx, e))?;
        out.push(PendingInvite {
            invite_id: InviteId::parse(&id)
                .map_err(|_| tampered("invites", &id, "the invite id does not parse"))?,
            roles: invite_roles(&id, &roles)?,
            realm_admin: flag("invites", &id, admin)?,
            expires_at,
            for_user_id: for_user.map(|u| user_id("invites", &id, &u)).transpose()?,
        });
    }
    Ok(out)
}

/// Inserts an invite. The same `invite_id` again is a no-op; the same `token_hash` under
/// another id is a constraint error.
///
/// # Errors
/// `Sqlite` on failure.
pub fn insert_invite(tx: &Transaction, i: &NewInvite) -> Result<(), StoreError> {
    let names: Vec<&str> = i.roles.iter().map(RoleName::as_str).collect();
    let roles = String::from_utf8(canonical_json(&serde_json::json!(names)))
        .map_err(|_| tampered("invites", &i.invite_id.to_string(), "roles is not UTF-8"))?;
    tx.execute(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, name_hint, \
         for_user_id, created_by, created_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(invite_id) DO NOTHING",
        params![
            i.invite_id.to_string(),
            i.token_hash.as_slice(),
            roles,
            i64::from(i.realm_admin),
            i.name_hint,
            i.for_user_id.map(|u| u.to_string()),
            i.created_by,
            i.created_at,
            i.expires_at,
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// Sets a user's state and `updated_at`.
///
/// # Errors
/// `Sqlite` on failure.
pub fn set_state(
    tx: &Transaction,
    user: &UserId,
    s: UserState,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE users SET state = ?1, updated_at = ?2 WHERE user_id = ?3",
        params![s.as_str(), now, user.to_string()],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

mod holdings;
pub use holdings::{
    clear_user_access, credential_ids, delete_credentials, end_session, live_gids, live_sids,
    pending_invite_ids_created_by, pending_invite_ids_for, revoke_family, void_invite,
};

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
use nbm_types::{canonical_json, InviteId, RoleName, Ulid, UserId};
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

/// The longest stored display name read back, in characters: far over the 64 the text rule
/// allows, so a stored name in any normalisation form fits, and a longer one is refused
/// without being held in memory.
pub(crate) const DISPLAY_NAME_READ: usize = 256;

/// The SQL that reads `users.display_name` bounded: its first [`DISPLAY_NAME_READ`] + 1
/// characters. Pair it with [`checked_display_name`].
pub(crate) const DISPLAY_NAME_SQL: &str = "substr(display_name, 1, 257)";

/// A stored display name, checked against the text rule every write path applies.
pub(crate) fn checked_display_name(table: &str, id: &str, s: String) -> Result<String, StoreError> {
    if s.chars().count() <= DISPLAY_NAME_READ
        && nbm_types::text_rule(&s, 1, 64, "/display_name").is_ok()
    {
        Ok(s)
    } else {
        Err(tampered(table, id, "a display name breaks the text rule"))
    }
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
            display_name: checked_display_name("users", &id, display_name)?,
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
    let mut roles: BTreeMap<String, Vec<RoleName>> = BTreeMap::new();
    let mut stmt = tx
        .prepare("SELECT user_id, role FROM user_roles ORDER BY user_id, role")
        .map_err(|e| sql(tx, e))?;
    let pairs = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| sql(tx, e))?;
    for p in pairs {
        let (uid, name) = p.map_err(|e| sql(tx, e))?;
        let parsed = role("user_roles", &uid, &name)?;
        roles.entry(uid).or_default().push(parsed);
    }
    let mut stmt = tx
        .prepare(&format!(
            "SELECT u.user_id, {DISPLAY_NAME_SQL}, u.state, u.realm_admin, u.created_at, \
             (SELECT COUNT(*) FROM credentials c WHERE c.user_id = u.user_id), \
             (SELECT MAX(c.last_used_at) FROM credentials c WHERE c.user_id = u.user_id) \
             FROM users u ORDER BY u.created_at, u.user_id"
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
        out.push(MemberRow {
            user_id: user_id("users", &id, &id)?,
            display_name: checked_display_name("users", &id, display_name)?,
            state: state("users", &id, &st)?,
            realm_admin: flag("users", &id, admin)?,
            passkeys: count("users", &id, passkeys)?,
            last_sign_in_at: last,
            created_at,
            roles: roles.remove(&id).unwrap_or_default(),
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
            "SELECT (SELECT COUNT(*) FROM users) + (SELECT COUNT(*) FROM invites \
             WHERE consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?1 \
             AND client_id IS NULL)",
            [now],
            |r| r.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    count("users", "*", n)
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

fn strings(tx: &Transaction, query: &str, id: &str) -> Result<Vec<String>, StoreError> {
    let mut stmt = tx.prepare(query).map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([id], |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| r.map_err(|e| sql(tx, e))).collect()
}

fn ulids(table: &str, rows: Vec<String>) -> Result<Vec<Ulid>, StoreError> {
    rows.iter()
        .map(|s| Ulid::parse(s).map_err(|_| tampered(table, s, "the public id does not parse")))
        .collect()
}

/// Public ids of the user's sessions that have not ended.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn live_sids(tx: &Transaction, user: &UserId) -> Result<Vec<Ulid>, StoreError> {
    let rows = strings(
        tx,
        "SELECT public_sid FROM sessions WHERE user_id = ?1 AND ended_at IS NULL \
         ORDER BY public_sid",
        &user.to_string(),
    )?;
    ulids("sessions", rows)
}

/// Public ids of the user's sessions that have not ended and whose passkey is gone (or
/// unrecorded): what a passkey removal leaves usable only by mistake.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn orphaned_sids(tx: &Transaction, user: &UserId) -> Result<Vec<Ulid>, StoreError> {
    let rows = strings(
        tx,
        "SELECT s.public_sid FROM sessions s WHERE s.user_id = ?1 AND s.ended_at IS NULL \
         AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.id = s.credential_id \
         AND c.user_id = s.user_id) ORDER BY s.public_sid",
        &user.to_string(),
    )?;
    ulids("sessions", rows)
}

/// Public ids of the user's unrevoked families whose passkey is gone (or unrecorded).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn orphaned_gids(tx: &Transaction, user: &UserId) -> Result<Vec<Ulid>, StoreError> {
    let rows = strings(
        tx,
        "SELECT f.public_gid FROM families f WHERE f.user_id = ?1 AND f.revoked_at IS NULL \
         AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.id = f.credential_id \
         AND c.user_id = f.user_id) ORDER BY f.public_gid",
        &user.to_string(),
    )?;
    ulids("families", rows)
}

/// Ends a session that has not ended and drops its gate sessions and codes; a no-op otherwise.
///
/// # Errors
/// `Sqlite` on failure.
pub fn end_session(tx: &Transaction, sid: &str, reason: &str, now: i64) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE sessions SET ended_at = ?1, end_reason = ?2 \
         WHERE public_sid = ?3 AND ended_at IS NULL",
        params![now, reason, sid],
    )
    .map_err(|e| sql(tx, e))?;
    // Unconditional: a session ended by another path must not leave a usable gate session
    // or an unredeemed code.
    for table in ["gate_sessions", "codes"] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE session_hash = \
                 (SELECT session_hash FROM sessions WHERE public_sid = ?1)"
            ),
            [sid],
        )
        .map_err(|e| sql(tx, e))?;
    }
    Ok(())
}

/// Public ids of the user's token families that are not revoked.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn live_gids(tx: &Transaction, user: &UserId) -> Result<Vec<Ulid>, StoreError> {
    let rows = strings(
        tx,
        "SELECT public_gid FROM families WHERE user_id = ?1 AND revoked_at IS NULL \
         ORDER BY public_gid",
        &user.to_string(),
    )?;
    ulids("families", rows)
}

/// Revokes a family that is not revoked; a no-op otherwise.
///
/// # Errors
/// `Sqlite` on failure.
pub fn revoke_family(
    tx: &Transaction,
    gid: &str,
    reason: &str,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE families SET revoked_at = ?1, revoke_reason = ?2 \
         WHERE public_gid = ?3 AND revoked_at IS NULL",
        params![now, reason, gid],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// Ids of unconsumed, unvoided invites bound to `user`, or created by `user` from the admin
/// page (`created_by` is `admin_page:<user_id>`), expired ones included. A member who is
/// disabled or reinvited loses both: an invite they minted as a realm admin does not outlive
/// their removal.
///
/// App-enrolment rows (`client_id` set) bind to no user, so the disable and reinvite sweeps
/// built on this leave them alone on purpose: they die by expiry and purge, and the
/// enrolment consume path gates on the client and realm state itself.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn pending_invite_ids_for(
    tx: &Transaction,
    user: &UserId,
) -> Result<Vec<InviteId>, StoreError> {
    invite_ids(
        tx,
        "SELECT invite_id FROM invites WHERE (for_user_id = ?1 \
         OR (client_id IS NULL AND created_by = 'admin_page:' || ?1)) \
         AND consumed_at IS NULL AND voided_at IS NULL ORDER BY invite_id",
        user,
    )
}

/// Ids of unconsumed, unvoided invites `user` created from the admin page, expired ones
/// included: what a member who stops being a realm admin can no longer stand behind.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn pending_invite_ids_created_by(
    tx: &Transaction,
    user: &UserId,
) -> Result<Vec<InviteId>, StoreError> {
    invite_ids(
        tx,
        "SELECT invite_id FROM invites WHERE client_id IS NULL \
         AND created_by = 'admin_page:' || ?1 \
         AND consumed_at IS NULL AND voided_at IS NULL ORDER BY invite_id",
        user,
    )
}

fn invite_ids(tx: &Transaction, query: &str, user: &UserId) -> Result<Vec<InviteId>, StoreError> {
    strings(tx, query, &user.to_string())?
        .iter()
        .map(|s| {
            InviteId::parse(s).map_err(|_| tampered("invites", s, "the invite id does not parse"))
        })
        .collect()
}

/// Voids an unconsumed, unvoided invite and deletes its ceremonies; a no-op otherwise.
///
/// # Errors
/// `Sqlite` on failure.
pub fn void_invite(tx: &Transaction, id: &InviteId, now: i64) -> Result<(), StoreError> {
    let id = id.to_string();
    tx.execute(
        "UPDATE invites SET voided_at = ?1 WHERE invite_id = ?2 \
         AND consumed_at IS NULL AND voided_at IS NULL",
        params![now, id],
    )
    .map_err(|e| sql(tx, e))?;
    // Unconditional: an invite voided by another path must not leave a finishable ceremony.
    // A consumed invite is skipped, as its ceremonies belong to the registration that used it.
    tx.execute(
        "DELETE FROM ceremonies WHERE invite_id = ?1 AND NOT EXISTS \
         (SELECT 1 FROM invites WHERE invite_id = ?1 AND consumed_at IS NOT NULL)",
        [&id],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// The `credential_id`s of the user's passkeys, in id order.
///
/// # Errors
/// `Sqlite` on failure.
pub fn credential_ids(tx: &Transaction, user: &UserId) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut stmt = tx
        .prepare("SELECT credential_id FROM credentials WHERE user_id = ?1 ORDER BY credential_id")
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([user.to_string()], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| r.map_err(|e| sql(tx, e))).collect()
}

/// Deletes the user's passkeys with these `credential_id`s and returns how many there
/// were. An id that is already gone (or belongs to someone else) is skipped.
///
/// # Errors
/// `Sqlite` on failure.
pub fn delete_credentials(
    tx: &Transaction,
    user: &UserId,
    ids: &[Vec<u8>],
) -> Result<u64, StoreError> {
    let user_id = user.to_string();
    let mut n: u64 = 0;
    for id in ids {
        let gone = tx
            .execute(
                "DELETE FROM credentials WHERE user_id = ?1 AND credential_id = ?2",
                params![user_id, id],
            )
            .map_err(|e| sql(tx, e))?;
        let gone = u64::try_from(gone)
            .map_err(|_| tampered("credentials", &user_id, "a count is negative"))?;
        n = n.saturating_add(gone);
    }
    Ok(n)
}

/// Deletes the user's ceremonies and codes, and the gate sessions of all their sessions.
///
/// # Errors
/// `Sqlite` on failure.
pub fn clear_user_access(tx: &Transaction, user: &UserId) -> Result<(), StoreError> {
    let id = user.to_string();
    for q in [
        "DELETE FROM ceremonies WHERE user_id = ?1",
        "DELETE FROM codes WHERE user_id = ?1",
        "DELETE FROM gate_sessions WHERE session_hash IN \
         (SELECT session_hash FROM sessions WHERE user_id = ?1)",
    ] {
        tx.execute(q, [&id]).map_err(|e| sql(tx, e))?;
    }
    Ok(())
}

//! Enrolment primitives: finding and consuming an invite, creating a user and granting
//! what the invite carries. Every function takes the caller's transaction.
use crate::error::StoreError;
use crate::members::{flag, invite_roles, sql, tampered, user_id};
use nbm_types::{InviteId, RoleName, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveInvite {
    pub invite_id: InviteId,
    pub for_user_id: Option<UserId>,
    pub name_hint: Option<String>,
    pub roles: Vec<RoleName>,
    pub realm_admin: bool,
    /// When the invite was made.
    pub created_at: i64,
}

type Raw = (String, Option<String>, Option<String>, String, i64, i64);

fn raw(r: &rusqlite::Row) -> rusqlite::Result<Raw> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
    ))
}

fn parse(
    (id, for_user, name_hint, roles, admin, created_at): Raw,
) -> Result<LiveInvite, StoreError> {
    Ok(LiveInvite {
        invite_id: InviteId::parse(&id)
            .map_err(|_| tampered("invites", &id, "the invite id does not parse"))?,
        for_user_id: for_user.map(|u| user_id("invites", &id, &u)).transpose()?,
        name_hint,
        roles: invite_roles(&id, &roles)?,
        realm_admin: flag("invites", &id, admin)?,
        created_at,
    })
}

/// The invite behind `token_hash` if it is unconsumed, unvoided and unexpired at `now`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn live_invite(
    tx: &Transaction,
    token_hash: &[u8; 32],
    now: i64,
) -> Result<Option<LiveInvite>, StoreError> {
    tx.query_row(
        "SELECT invite_id, for_user_id, name_hint, roles, realm_admin, created_at FROM invites \
         WHERE token_hash = ?1 AND consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?2 \
         AND client_id IS NULL",
        params![token_hash.as_slice(), now],
        raw,
    )
    .optional()
    .map_err(|e| sql(tx, e))?
    .map(parse)
    .transpose()
}

/// Consumes the invite if it is still live; `None` if it was consumed, voided or expired, or
/// was made on the admin page by a member who is no longer an active realm admin. The maker
/// is checked here, in the consuming transaction, because `now` may come from before the
/// transaction began: an invite lasts only as long as its maker could still make it.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn consume(
    tx: &Transaction,
    invite_id: &InviteId,
    by: &UserId,
    now: i64,
) -> Result<Option<LiveInvite>, StoreError> {
    tx.query_row(
        "UPDATE invites SET consumed_at = ?3, consumed_by_user = ?2 \
         WHERE invite_id = ?1 AND consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?3 \
         AND client_id IS NULL AND (substr(created_by, 1, 11) != 'admin_page:' OR EXISTS \
         (SELECT 1 FROM users WHERE 'admin_page:' || users.user_id = invites.created_by \
         AND users.state = 'active' AND users.realm_admin = 1)) \
         RETURNING invite_id, for_user_id, name_hint, roles, realm_admin, created_at",
        params![invite_id.to_string(), by.to_string(), now],
        raw,
    )
    .optional()
    .map_err(|e| sql(tx, e))?
    .map(parse)
    .transpose()
}

/// The user's WebAuthn user handle; `None` if there is no such user.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the handle is not 16 bytes.
pub fn user_handle(tx: &Transaction, user: &UserId) -> Result<Option<[u8; 16]>, StoreError> {
    tx.query_row(
        "SELECT user_handle FROM users WHERE user_id = ?1",
        [user.to_string()],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map_err(|e| sql(tx, e))?
    .map(|h| {
        h.try_into().map_err(|_| {
            tampered(
                "users",
                &user.to_string(),
                "the user handle is not 16 bytes",
            )
        })
    })
    .transpose()
}

/// Inserts an active, non-admin user with no roles.
///
/// # Errors
/// `Sqlite` on failure (including a duplicate id or handle).
pub fn create_user(
    tx: &Transaction,
    user: &UserId,
    handle: &[u8; 16],
    display_name: &str,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO users (user_id, user_handle, display_name, state, realm_admin, created_at, \
         updated_at) VALUES (?1, ?2, ?3, 'active', 0, ?4, ?4)",
        params![user.to_string(), handle.as_slice(), display_name, now],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// Sets a user's display name.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if there is no such user.
pub fn set_display_name(
    tx: &Transaction,
    user: &UserId,
    name: &str,
    now: i64,
) -> Result<(), StoreError> {
    let n = tx
        .execute(
            "UPDATE users SET display_name = ?2, updated_at = ?3 WHERE user_id = ?1",
            params![user.to_string(), name, now],
        )
        .map_err(|e| sql(tx, e))?;
    if n == 1 {
        Ok(())
    } else {
        Err(tampered("users", &user.to_string(), "the row is missing"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub roles_added: Vec<RoleName>,
    pub admin_granted: bool,
}

/// Adds roles the user lacks and, if asked, the admin flag; never removes either.
///
/// # Errors
/// `Sqlite` on failure.
pub fn grant(
    tx: &Transaction,
    user: &UserId,
    roles: &[RoleName],
    realm_admin: bool,
    now: i64,
) -> Result<Granted, StoreError> {
    let id = user.to_string();
    let mut roles_added = Vec::new();
    for role in roles {
        let n = tx
            .execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role) VALUES (?1, ?2)",
                params![id, role.as_str()],
            )
            .map_err(|e| sql(tx, e))?;
        if n == 1 {
            roles_added.push(role.clone());
        }
    }
    if !roles_added.is_empty() {
        tx.execute(
            "UPDATE users SET updated_at = ?2 WHERE user_id = ?1",
            params![id, now],
        )
        .map_err(|e| sql(tx, e))?;
    }
    let admin_granted = realm_admin
        && tx
            .execute(
                "UPDATE users SET realm_admin = 1, updated_at = ?2 \
                 WHERE user_id = ?1 AND realm_admin = 0",
                params![id, now],
            )
            .map_err(|e| sql(tx, e))?
            == 1;
    Ok(Granted {
        roles_added,
        admin_granted,
    })
}

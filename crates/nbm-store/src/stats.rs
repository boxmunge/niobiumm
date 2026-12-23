//! Read-only counts the admin socket reports (`realm.status`, `health`). Everything here
//! reads an untrusted store, so each count is a plain aggregate and nothing is parsed from
//! a row beyond an integer or a role name.
use crate::error::StoreError;
use nbm_types::RoleName;
use rusqlite::Transaction;
use std::collections::BTreeMap;

/// The longest role name (`RoleName`).
const ROLE_NAME_MAX: usize = 32;
/// More distinct assigned roles than any configuration can hold (it caps roles at 64,
/// active and disabled together); past this the store is not one admin wrote to.
pub const MAX_DISTINCT_ROLES: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealmStats {
    pub users_active: u64,
    pub users_disabled: u64,
    /// Member invites neither used, voided nor expired at `now` (app enrolments excluded).
    pub invited: u64,
    pub realm_admins: u64,
    /// Active realm admins holding at least one passkey.
    pub realm_admins_signable: u64,
    /// Users assigned each role (any user state), keyed by role name.
    pub role_assignments: BTreeMap<String, u64>,
    /// Staged journal lines not yet appended.
    pub outbox_pending: u64,
}

fn count(tx: &Transaction, sql: &str, params: impl rusqlite::Params) -> Result<u64, StoreError> {
    let n: i64 = tx
        .query_row(sql, params, |r| r.get(0))
        .map_err(|e| StoreError::sqlite(tx, e))?;
    u64::try_from(n).map_err(|_| StoreError::Tampered("a count is negative".into()))
}

/// Counts users, realm admins, role assignments, pending invites and the outbox.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a count is out of range, a role name is malformed or
/// more than [`MAX_DISTINCT_ROLES`] roles are assigned.
pub fn realm_stats(tx: &Transaction, now: i64) -> Result<RealmStats, StoreError> {
    let users = |state: &str| count(tx, "SELECT COUNT(*) FROM users WHERE state = ?1", [state]);
    let err = |e| StoreError::sqlite(tx, e);
    // At most a role name's length plus one is read from each row, so a longer value is
    // refused without being held in memory.
    let mut stmt = tx
        .prepare(&format!(
            "SELECT substr(role, 1, {}), COUNT(*) FROM user_roles GROUP BY role",
            ROLE_NAME_MAX + 1
        ))
        .map_err(err)?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .map_err(err)?;
    let mut role_assignments = BTreeMap::new();
    for row in rows {
        let (role, n) = row.map_err(err)?;
        RoleName::parse(&role)
            .map_err(|_| StoreError::Tampered("user_roles holds a malformed role name".into()))?;
        let n = u64::try_from(n).map_err(|_| StoreError::Tampered("a count is negative".into()))?;
        role_assignments.insert(role, n);
        if role_assignments.len() > MAX_DISTINCT_ROLES {
            return Err(StoreError::Tampered(format!(
                "user_roles names more than {MAX_DISTINCT_ROLES} distinct roles"
            )));
        }
    }
    Ok(RealmStats {
        users_active: users("active")?,
        users_disabled: users("disabled")?,
        invited: count(
            tx,
            "SELECT COUNT(*) FROM invites WHERE consumed_at IS NULL AND voided_at IS NULL \
             AND expires_at > ?1 AND client_id IS NULL",
            [now],
        )?,
        realm_admins: count(
            tx,
            "SELECT COUNT(*) FROM users WHERE state = 'active' AND realm_admin = 1",
            [],
        )?,
        realm_admins_signable: count(
            tx,
            "SELECT COUNT(*) FROM users u WHERE u.state = 'active' AND u.realm_admin = 1 \
             AND EXISTS (SELECT 1 FROM credentials c WHERE c.user_id = u.user_id)",
            [],
        )?,
        role_assignments,
        outbox_pending: count(tx, "SELECT COUNT(*) FROM journal_outbox", [])?,
    })
}

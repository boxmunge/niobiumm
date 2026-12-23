//! Gate sessions: one row per protected host a browser is signed in to, bound to a realm
//! session. The check reads a row and everything it needs to decide in one keyed statement.
//! Every function takes the caller's transaction; a malformed row is `StoreError::Tampered`.
use crate::error::StoreError;
use crate::members::{flag, sql, tampered, user_id};
use nbm_types::{Host, RoleName, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGateSession {
    pub cookie_hash: [u8; 32],
    pub host: Host,
    pub session_hash: [u8; 32],
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateHit {
    pub session_hash: [u8; 32],
    pub user_id: UserId,
    /// Whether the realm session is live under the same rule as `sessions::live`, and its
    /// credential row still exists.
    pub live: bool,
    pub last_seen_at: i64,
    /// The user's raw `user_roles`, sorted; empty when `live` is false.
    pub roles: Vec<RoleName>,
}

/// Keyed by the `gate_sessions` primary key; `?1` cookie hash, `?2` now, `?3` restore epoch,
/// `?4` host. Roles are joined with `char(31)`, outside the role-name alphabet, so a tampered `a b` is
/// one malformed name rather than two roles.
const LOOKUP: &str = "SELECT g.session_hash, s.user_id, s.last_seen_at, \
     (s.ended_at IS NULL AND ?2 < s.idle_expires_at AND ?2 < s.absolute_expires_at \
      AND (?3 IS NULL OR s.created_at >= ?3) AND u.state = 'active' \
      AND EXISTS (SELECT 1 FROM credentials c WHERE c.id = s.credential_id \
                  AND c.user_id = s.user_id)), \
     (SELECT group_concat(r.role, char(31)) FROM user_roles r WHERE r.user_id = s.user_id), \
     (SELECT count(*) FROM user_roles r WHERE r.user_id = s.user_id) \
     FROM gate_sessions g \
     JOIN sessions s ON s.session_hash = g.session_hash \
     JOIN users u ON u.user_id = s.user_id \
     WHERE g.cookie_hash = ?1 AND g.host = ?4 AND (?3 IS NULL OR g.created_at >= ?3)";

type Raw = (Vec<u8>, String, i64, i64, Option<String>, i64);

/// The gate session behind `cookie_hash` on exactly `host`, or `None` when there is none or
/// it was created before the restore epoch.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn lookup(
    tx: &Transaction,
    cookie_hash: &[u8; 32],
    host: &Host,
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<GateHit>, StoreError> {
    let raw: Option<Raw> = tx
        .query_row(
            LOOKUP,
            params![cookie_hash.as_slice(), now, restore_epoch, host.as_str()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(hit).transpose()
}

fn hit((hash, user, last_seen_at, live, roles, role_count): Raw) -> Result<GateHit, StoreError> {
    const T: &str = "gate_sessions";
    let session_hash = <[u8; 32]>::try_from(hash.as_slice())
        .map_err(|_| tampered(T, &user, "the session hash is not 32 bytes"))?;
    let live = flag(T, &user, live)?;
    let mut parsed = Vec::new();
    if let (true, Some(roles)) = (live, roles.as_deref()) {
        for name in roles.split('\u{1f}') {
            parsed.push(
                RoleName::parse(name)
                    .map_err(|_| tampered("user_roles", &user, "a role name does not parse"))?,
            );
        }
        // A name holding the delimiter would split into several valid names: the row count
        // must match what was parsed.
        if i64::try_from(parsed.len()) != Ok(role_count) {
            return Err(tampered(
                "user_roles",
                &user,
                "a role name holds the delimiter",
            ));
        }
        parsed.sort();
    }
    Ok(GateHit {
        session_hash,
        user_id: user_id("sessions", &user, &user)?,
        live,
        last_seen_at,
        roles: parsed,
    })
}

/// Test hook: the `EXPLAIN QUERY PLAN` detail lines of [`lookup`]'s statement.
///
/// # Errors
/// `Sqlite` on failure.
#[cfg(feature = "test-hooks")]
pub fn lookup_plan(tx: &Transaction) -> Result<Vec<String>, StoreError> {
    let mut stmt = tx
        .prepare(&format!("EXPLAIN QUERY PLAN {LOOKUP}"))
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map(params![[0u8; 32].as_slice(), 0, 0, ""], |r| {
            r.get::<_, String>(3)
        })
        .map_err(|e| sql(tx, e))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(|e| sql(tx, e))
}

/// Gate sessions one realm session keeps per host: the new one and the one before it, whose
/// cookie a second tab's sign-in may still have left in the browser.
pub const PER_HOST: i64 = 2;
/// Most gate sessions one realm session may hold across all hosts.
pub const PER_SESSION: i64 = 256;

/// Inserts a gate session created at `now`, first dropping the realm session's older rows
/// for the same host beyond [`PER_HOST`], so signing in to a host again replaces rather than
/// adds. `false`, inserting nothing, when the realm session already holds [`PER_SESSION`]
/// rows across hosts.
///
/// # Errors
/// `Sqlite` on failure (a duplicate cookie hash included).
pub fn create(tx: &Transaction, s: &NewGateSession) -> Result<bool, StoreError> {
    tx.execute(
        "DELETE FROM gate_sessions WHERE session_hash = ?1 AND host = ?2 AND rowid NOT IN \
         (SELECT rowid FROM gate_sessions WHERE session_hash = ?1 AND host = ?2 \
          ORDER BY created_at DESC, rowid DESC LIMIT ?3)",
        params![
            s.session_hash.as_slice(),
            s.host.as_str(),
            PER_HOST.saturating_sub(1)
        ],
    )
    .map_err(|e| sql(tx, e))?;
    let held: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM gate_sessions WHERE session_hash = ?1",
            [s.session_hash.as_slice()],
            |r| r.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    if held >= PER_SESSION {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO gate_sessions (cookie_hash, host, session_hash, created_at) \
         VALUES (?1, ?2, ?3, ?4)",
        params![
            s.cookie_hash.as_slice(),
            s.host.as_str(),
            s.session_hash.as_slice(),
            s.now
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(true)
}

/// Deletes the gate session behind `cookie_hash` on `host`; `true` when a row was deleted. A row
/// of the same cookie on another host is left alone: a gate session is bound to its exact host.
///
/// # Errors
/// `Sqlite` on failure.
pub fn delete(tx: &Transaction, cookie_hash: &[u8; 32], host: &Host) -> Result<bool, StoreError> {
    let n = tx
        .execute(
            "DELETE FROM gate_sessions WHERE cookie_hash = ?1 AND host = ?2",
            params![cookie_hash.as_slice(), host.as_str()],
        )
        .map_err(|e| sql(tx, e))?;
    Ok(n == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const U: &str = "01jf1000000000000000000001";

    #[test]
    fn hit_rejects_a_short_session_hash() {
        let e = hit((vec![1; 31], U.into(), 5, 1, None, 0)).unwrap_err();
        assert!(matches!(e, StoreError::Tampered(_)), "{e:?}");
    }

    #[test]
    fn hit_rejects_a_bad_flag() {
        let e = hit((vec![1; 32], U.into(), 5, 2, None, 0)).unwrap_err();
        assert!(matches!(e, StoreError::Tampered(_)), "{e:?}");
    }
}

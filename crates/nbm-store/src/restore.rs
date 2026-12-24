//! Primitives for `restore.finalise` (contract v2 §9.3): the integrity check, the runtime
//! reset of step 6, and the idempotent effects that journal replay applies.
use crate::error::StoreError;
use crate::meta;
use crate::open::Store;
use nbm_types::{ErrorCode, NbmError};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

/// How long one `PRAGMA integrity_check` may run: it reads the whole store, so it gets far
/// more than the statement limit (a store at the 4 GiB cap needs about 7 MB/s).
pub const INTEGRITY_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);

/// Runs `PRAGMA integrity_check` on `store`, allowed `limit` (see [`check_integrity`]).
///
/// # Errors
/// As [`check_integrity`].
pub fn integrity_check(store: &Store, limit: std::time::Duration) -> Result<(), StoreError> {
    check_integrity(store.conn(), limit)
}

/// Runs `PRAGMA integrity_check(1)` with a statement limit of `limit`.
///
/// # Errors
/// `Tampered("integrity_check: <first message>")` unless the single row `ok` comes back, or
/// SQLite reports corruption while running it; an interrupted check (out of time, or
/// stopped) is `export_too_slow` naming the store's size and the time it ran, never a
/// damaged store; `Sqlite` on other failures.
pub(crate) fn check_integrity(
    conn: &Connection,
    limit: std::time::Duration,
) -> Result<(), StoreError> {
    let started = std::time::Instant::now();
    let tampered = |m: String| StoreError::Tampered(format!("integrity_check: {m}"));
    let run = || -> rusqlite::Result<Vec<String>> {
        let mut stmt = conn.prepare("PRAGMA integrity_check(1)")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect()
    };
    match crate::admin_conn::long_statements(limit, run) {
        Ok(rows) if matches!(rows.as_slice(), [only] if only == "ok") => Ok(()),
        Ok(rows) => Err(tampered(rows.into_iter().next().unwrap_or_default())),
        Err(rusqlite::Error::SqliteFailure(f, m))
            if matches!(
                f.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ) =>
        {
            Err(tampered(m.unwrap_or_else(|| f.to_string())))
        }
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) => {
            let size = conn.path().and_then(|p| std::fs::metadata(p).ok());
            Err(StoreError::Refused(too_slow(
                size.map_or(0, |m| m.len()),
                started.elapsed(),
                limit,
            )))
        }
        Err(e) => Err(StoreError::sqlite(conn, e)),
    }
}

/// The integrity check of a store of `size` bytes ran out of its `limit` after `took`.
fn too_slow(size: u64, took: std::time::Duration, limit: std::time::Duration) -> NbmError {
    NbmError::new(
        ErrorCode::ExportTooSlow,
        Some("/args/realm".into()),
        format!("The restored store holds {size} bytes, and its integrity check did not finish within the {} seconds it has ({} s elapsed): the data disk is too slow for a store of this size. Nothing was changed; this does not mean the store is damaged.", limit.as_secs(), took.as_secs()),
        "Run restore.finalise again when the disk is less busy, or give admin's data a faster disk.",
    )
}

/// Finalise step 6: deletes every session, refresh token, family, code, gate session and
/// ceremony, voids every invite not consumed or voided (enrolment invites included) at
/// `epoch`, clears the outbox, sets `meta.restore_epoch` and clears the attested head: a store
/// these steps changed is no longer the copy its `snapshot.taken` entry names, so no later
/// finalise places it there (a resume takes the start from its intent). `deny_jti` and
/// `rate_buckets` are kept. Idempotent.
///
/// Returns the number of sessions live at `epoch` (not ended, both expiries after it), for `Counts.sessions_ended`.
///
/// # Errors
/// `Sqlite` on failure, `Tampered` unless `meta` holds exactly one row.
pub fn reset_runtime(tx: &Transaction, epoch: i64) -> Result<u64, StoreError> {
    let live: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE ended_at IS NULL \
             AND idle_expires_at > ?1 AND absolute_expires_at > ?1",
            [epoch],
            |r| r.get(0),
        )
        .map_err(|e| StoreError::sqlite(tx, e))?;
    // Dependants first.
    for table in [
        "refresh_tokens",
        "families",
        "codes",
        "gate_sessions",
        "ceremonies",
        "sessions",
        "journal_outbox",
    ] {
        tx.execute(&format!("DELETE FROM {table}"), [])
            .map_err(|e| StoreError::sqlite(tx, e))?;
    }
    tx.execute(
        "UPDATE invites SET voided_at = ?1 WHERE consumed_at IS NULL AND voided_at IS NULL",
        [epoch],
    )
    .map_err(|e| StoreError::sqlite(tx, e))?;
    meta::set_restore_epoch(tx, epoch)?;
    tx.execute(
        "UPDATE meta SET attested_head_seq = NULL, attested_head_hash = NULL",
        [],
    )
    .map_err(|e| StoreError::sqlite(tx, e))?;
    u64::try_from(live).map_err(|_| StoreError::Tampered("negative session count".into()))
}

/// One replayed reduction (spec §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect<'a> {
    SetActive {
        user: &'a str,
        active: bool,
    },
    DeleteCredentials {
        user: &'a str,
    },
    DeleteCredential {
        user: &'a str,
        credential_id: &'a [u8],
    },
    Assign {
        user: &'a str,
        role: &'a str,
    },
    Unassign {
        user: &'a str,
        role: &'a str,
    },
    SetRealmAdmin {
        user: &'a str,
        on: bool,
    },
    PurgeRole {
        role: &'a str,
    },
}

/// Applies `e`, stamping `updated_at = at` where the user row changes. Returns `false`,
/// writing nothing, when the subject (the user, and for `DeleteCredential` the user's own
/// credential too) is missing. `PurgeRole` always returns `true`. Every effect is idempotent.
///
/// # Errors
/// `Sqlite` on failure.
pub fn apply(tx: &Transaction, e: &Effect<'_>, at: i64) -> Result<bool, StoreError> {
    // Runs `sql` only when `user` exists; `false`, writing nothing, otherwise.
    let on_user = |user: &str, sql: &str, p: &[&dyn rusqlite::ToSql]| {
        if !user_exists(tx, user)? {
            return Ok(false);
        }
        tx.execute(sql, p)
            .map_err(|err| StoreError::sqlite(tx, err))?;
        Ok(true)
    };
    match *e {
        Effect::SetActive { user, active } => on_user(
            user,
            "UPDATE users SET state = ?1, updated_at = ?2 WHERE user_id = ?3 AND state <> ?1",
            params![if active { "active" } else { "disabled" }, at, user],
        ),
        Effect::DeleteCredentials { user } => on_user(
            user,
            "DELETE FROM credentials WHERE user_id = ?1",
            params![user],
        ),
        Effect::DeleteCredential {
            user,
            credential_id,
        } => {
            let owned = tx
                .query_row(
                    "SELECT 1 FROM credentials WHERE user_id = ?1 AND credential_id = ?2",
                    params![user, credential_id],
                    |_| Ok(()),
                )
                .optional()
                .map_err(|err| StoreError::sqlite(tx, err))?;
            if owned.is_none() {
                return Ok(false);
            }
            on_user(
                user,
                "DELETE FROM credentials WHERE user_id = ?1 AND credential_id = ?2",
                params![user, credential_id],
            )
        }
        Effect::Assign { user, role } => on_user(
            user,
            "INSERT OR IGNORE INTO user_roles (user_id, role) VALUES (?1, ?2)",
            params![user, role],
        ),
        Effect::Unassign { user, role } => on_user(
            user,
            "DELETE FROM user_roles WHERE user_id = ?1 AND role = ?2",
            params![user, role],
        ),
        Effect::SetRealmAdmin { user, on } => on_user(
            user,
            "UPDATE users SET realm_admin = ?1, updated_at = ?2 \
             WHERE user_id = ?3 AND realm_admin <> ?1",
            params![i64::from(on), at, user],
        ),
        Effect::PurgeRole { role } => {
            crate::role_purge::purge_role(tx, role)?;
            Ok(true)
        }
    }
}

/// Whether the user row exists.
pub fn user_exists(tx: &Transaction, user: &str) -> Result<bool, StoreError> {
    tx.query_row("SELECT 1 FROM users WHERE user_id = ?1", [user], |_| Ok(()))
        .optional()
        .map(|r| r.is_some())
        .map_err(|e| StoreError::sqlite(tx, e))
}

/// Whether a credential row with this credential id exists.
pub fn credential_exists(tx: &Transaction, cred: &[u8]) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT 1 FROM credentials WHERE credential_id = ?1",
        [cred],
        |_| Ok(()),
    )
    .optional()
    .map(|r| r.is_some())
    .map_err(|e| StoreError::sqlite(tx, e))
}

/// Marks the active users before a replay, in a TEMP table: no ids are held in a Rust
/// collection. The store keeps temp tables in SQLite's memory (`temp_store=MEMORY`, as the
/// containers have no writable temp directory), about one small row per active user.
pub fn mark_active(tx: &Transaction) -> Result<(), StoreError> {
    tx.execute_batch(
        "DROP TABLE IF EXISTS temp.replay_active;
         CREATE TEMP TABLE replay_active AS SELECT user_id FROM users WHERE state = 'active';",
    )
    .map_err(|e| StoreError::sqlite(tx, e))
}

/// How many users [`mark_active`] marked are no longer active.
pub fn no_longer_active(tx: &Transaction) -> Result<u64, StoreError> {
    let n: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM temp.replay_active a WHERE NOT EXISTS \
             (SELECT 1 FROM users u WHERE u.user_id = a.user_id AND u.state = 'active')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| StoreError::sqlite(tx, e))?;
    u64::try_from(n).map_err(|_| StoreError::Tampered("negative user count".into()))
}

/// The number of credential rows.
pub fn credential_count(tx: &Transaction) -> Result<u64, StoreError> {
    let n: i64 = tx
        .query_row("SELECT count(rowid) FROM credentials", [], |r| r.get(0))
        .map_err(|e| StoreError::sqlite(tx, e))?;
    u64::try_from(n).map_err(|_| StoreError::Tampered("negative credential count".into()))
}

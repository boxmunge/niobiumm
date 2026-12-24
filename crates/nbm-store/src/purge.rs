//! The tick's purge of rows nothing can use any more (spec §2.6). Store-only: nothing here
//! is journaled, and nothing here touches users, credentials, member invites or the audit log.
use crate::error::StoreError;
use crate::refresh::USED_TOKEN_KEPT_SECS;
use rusqlite::Transaction;

/// Ended sessions and dead refresh families are kept this long (seconds) after they die.
pub const GRACE_SECS: i64 = 86_400;

/// The longest failure-counter window (seconds). A bucket row is dead once its window ends.
pub const RATE_WINDOW_MAX_SECS: i64 = 600;

/// How many rows each purge removed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Purged {
    pub codes: usize,
    pub ceremonies: usize,
    pub rate_buckets: usize,
    pub deny_jti: usize,
    pub sessions: usize,
    pub gate_sessions: usize,
    pub families: usize,
    pub refresh_tokens: usize,
    pub enrolments: usize,
}

/// A session is dead once it has been ended, or has passed its idle or absolute expiry, more
/// than a day ago (`?1`). Nothing sets `ended_at` on a session that simply expires.
const DEAD_SESSION: &str = "(ended_at < ?1 OR idle_expires_at < ?1 OR absolute_expires_at < ?1)";

/// Deletes, as of `now`: codes, ceremonies and denied-token entries past their expiry; rate
/// buckets whose window has ended; sessions ended or expired more than a day ago that no
/// family still names unless it is revoked or absolutely expired, and the gate sessions of
/// every session dead that long; refresh families revoked, idle-expired or absolutely expired
/// more than a day ago, with their tokens; used refresh tokens of live families rotated more
/// than `USED_TOKEN_KEPT_SECS` ago; and app-enrolment invites expired or consumed more
/// than a day ago.
///
/// # Errors
/// `Sqlite` on failure.
pub fn purge_expired(tx: &Transaction, now: i64) -> Result<Purged, StoreError> {
    let cut = now.saturating_sub(GRACE_SECS);
    let run = |sql: &str, at: i64| tx.execute(sql, [at]).map_err(|e| StoreError::sqlite(tx, e));
    // Dependants go first: their parents' rows decide which of them are dead.
    // A gate session of a dead session is never live again, whatever families remain.
    let gate_sessions = run(
        &format!(
            "DELETE FROM gate_sessions WHERE session_hash IN \
             (SELECT session_hash FROM sessions WHERE {DEAD_SESSION})"
        ),
        cut,
    )?;
    let refresh_tokens = run(
        "DELETE FROM refresh_tokens WHERE family_id IN (SELECT family_id FROM families \
         WHERE revoked_at < ?1 OR idle_expires_at < ?1 OR absolute_expires_at < ?1)",
        cut,
    )?
    .saturating_add(run(
        "DELETE FROM refresh_tokens WHERE used_at < ?1",
        now.saturating_sub(USED_TOKEN_KEPT_SECS),
    )?);
    Ok(Purged {
        codes: run("DELETE FROM codes WHERE expires_at < ?1", now)?,
        ceremonies: run("DELETE FROM ceremonies WHERE expires_at < ?1", now)?,
        rate_buckets: run(
            "DELETE FROM rate_buckets WHERE window_start < ?1",
            now.saturating_sub(RATE_WINDOW_MAX_SECS),
        )?,
        deny_jti: run("DELETE FROM deny_jti WHERE expires_at < ?1", now)?,
        // A family that is neither revoked nor absolutely expired still needs its
        // session's sid, `auth_time` and `amr` for the ID tokens it refreshes.
        sessions: tx
            .execute(
                &format!(
                    "DELETE FROM sessions WHERE {DEAD_SESSION} \
                     AND NOT EXISTS (SELECT 1 FROM families f \
                       WHERE f.session_hash = sessions.session_hash AND f.revoked_at IS NULL \
                       AND ?2 < f.absolute_expires_at)"
                ),
                [cut, now],
            )
            .map_err(|e| StoreError::sqlite(tx, e))?,
        gate_sessions,
        families: run(
            "DELETE FROM families \
             WHERE revoked_at < ?1 OR idle_expires_at < ?1 OR absolute_expires_at < ?1",
            cut,
        )?,
        refresh_tokens,
        enrolments: run(
            "DELETE FROM invites WHERE client_id IS NOT NULL \
             AND (expires_at < ?1 OR consumed_at < ?1)",
            cut,
        )?,
    })
}

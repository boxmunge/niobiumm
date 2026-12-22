//! The access-token deny list (`deny_jti`, contract §4.7): a revoked access token's `jti`
//! until the token would have expired anyway. The tick purges rows past their expiry.
use crate::error::StoreError;
use crate::members::sql;
use nbm_types::Ulid;
use rusqlite::{params, Transaction};

/// Denies `jti` until `expires_at`. Returns `true` when the row is new; an existing row is
/// left as it is.
///
/// # Errors
/// `Sqlite` on failure.
pub fn insert(tx: &Transaction, jti: &Ulid, expires_at: i64) -> Result<bool, StoreError> {
    let n = tx
        .execute(
            "INSERT OR IGNORE INTO deny_jti (jti, expires_at) VALUES (?1, ?2)",
            params![jti.to_string(), expires_at],
        )
        .map_err(|e| sql(tx, e))?;
    Ok(n == 1)
}

/// Whether `jti` is denied at `now` (its row exists with `expires_at > now`).
///
/// # Errors
/// `Sqlite` on failure.
pub fn is_denied(tx: &Transaction, jti: &Ulid, now: i64) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM deny_jti WHERE jti = ?1 AND expires_at > ?2)",
        params![jti.to_string(), now],
        |r| r.get(0),
    )
    .map_err(|e| sql(tx, e))
}

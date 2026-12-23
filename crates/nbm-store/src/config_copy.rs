//! The store's copy of the configuration revision: `admin` writes `config_copy` in the same
//! transaction as every configuration change, so a write transaction that reads it sees the
//! revision in force for that transaction.
use crate::error::StoreError;
use nbm_types::{ErrorCode, NbmError};
use rusqlite::Transaction;

/// The configuration revision `admin` last committed to this store.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` when the revision is negative.
pub fn revision(tx: &Transaction) -> Result<u64, StoreError> {
    let n: i64 = tx
        .query_row("SELECT revision FROM config_copy", [], |r| r.get(0))
        .map_err(|e| StoreError::sqlite(tx, e))?;
    u64::try_from(n).map_err(|_| StoreError::Tampered("config_copy.revision is negative".into()))
}

/// Refuses, inside a write transaction, a change decided from configuration revision
/// `decided_at` when the store has since committed a different one: what the change grants
/// was checked against a configuration no longer in force. The caller retries.
///
/// # Errors
/// `Refused` (`realm_not_ready`) on a different revision; as [`revision`].
pub fn require(tx: &Transaction, decided_at: u64) -> Result<(), StoreError> {
    let current = revision(tx)?;
    if current == decided_at {
        return Ok(());
    }
    Err(StoreError::Refused(NbmError::new(
        ErrorCode::RealmNotReady,
        None,
        format!(
            "the realm's configuration changed from revision {decided_at} to {current} while this request was in flight"
        ),
        "Retry the request.",
    )))
}

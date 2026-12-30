//! The store's copy of the configuration revision: `admin` writes `config_copy` in the same
//! transaction as every configuration change, so a write transaction that reads it sees the
//! revision in force for that transaction.
use crate::error::StoreError;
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

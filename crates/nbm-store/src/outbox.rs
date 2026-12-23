//! `journal_outbox`: events staged by `front` for `admin` to journal (spec §4.3).
//! Rows are untrusted bytes; `admin` parses them as untrusted JSON.
use crate::error::StoreError;
use rusqlite::{params, types::ValueRef, Transaction};

/// Stages one event; returns its `staging_id`.
///
/// # Errors
/// `Sqlite` on failure.
pub fn stage(tx: &Transaction, event_json: &[u8]) -> Result<i64, StoreError> {
    tx.execute(
        "INSERT INTO journal_outbox (event_json) VALUES (?1)",
        params![event_json],
    )
    .map_err(|e| StoreError::sqlite(tx, e))?;
    Ok(tx.last_insert_rowid())
}

/// Whether at least `n` events are staged. Reads at most `n` rows.
///
/// # Errors
/// `Sqlite` on failure.
pub fn at_least(tx: &Transaction, n: usize) -> Result<bool, StoreError> {
    let n = i64::try_from(n).unwrap_or(i64::MAX);
    let found: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM (SELECT 1 FROM journal_outbox LIMIT ?1)",
            params![n],
            |r| r.get(0),
        )
        .map_err(|e| StoreError::sqlite(tx, e))?;
    Ok(found >= n)
}

/// Reads up to `limit` staged events in staging order.
///
/// # Errors
/// `Sqlite` on failure (including a row over the connection's length limit); `Tampered`
/// if a row has the wrong type or shape.
pub fn read(tx: &Transaction, limit: usize) -> Result<Vec<(i64, Vec<u8>)>, StoreError> {
    let err = |e| StoreError::sqlite(tx, e);
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = tx
        .prepare("SELECT staging_id, event_json FROM journal_outbox ORDER BY staging_id LIMIT ?1")
        .map_err(err)?;
    let rows = stmt
        .query_map(params![limit], |r| {
            let id = match r.get_ref(0)? {
                ValueRef::Integer(i) => i,
                _ => return Ok(None),
            };
            Ok(match r.get_ref(1)? {
                ValueRef::Text(b) | ValueRef::Blob(b) => Some((id, b.to_vec())),
                _ => None,
            })
        })
        .map_err(err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(err)?.ok_or_else(|| {
            StoreError::Tampered("journal_outbox row has an invalid shape".into())
        })?);
    }
    Ok(out)
}

/// Deletes the given staged events.
///
/// # Errors
/// `Sqlite` on failure.
pub fn delete(tx: &Transaction, ids: &[i64]) -> Result<(), StoreError> {
    let mut stmt = tx
        .prepare("DELETE FROM journal_outbox WHERE staging_id = ?1")
        .map_err(|e| StoreError::sqlite(tx, e))?;
    for id in ids {
        stmt.execute(params![id])
            .map_err(|e| StoreError::sqlite(tx, e))?;
    }
    Ok(())
}

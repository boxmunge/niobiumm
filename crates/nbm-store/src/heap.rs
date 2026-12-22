//! The process-wide SQLite heap limit. With temp structures in memory (`temp_store=MEMORY`,
//! the containers' roots are read-only), a large sort or statement journal grows the heap;
//! under the limit SQLite fails that statement with `SQLITE_NOMEM`, which maps to a clean
//! `internal` error, instead of the container being killed at its memory limit.
use crate::StoreError;
use nbm_types::{ErrorCode, NbmError};
use rusqlite::Connection;

/// Sets SQLite's hard heap limit for this whole process to `bytes`. The limit can only be
/// lowered once set.
///
/// # Errors
/// `internal` when SQLite does not report `bytes` as its limit afterwards (a higher limit
/// asked after a lower one, say).
pub fn cap_heap(bytes: u64) -> Result<(), NbmError> {
    let wanted = i64::try_from(bytes).map_err(|_| refused(bytes, "too large"))?;
    let sq = |e: rusqlite::Error| refused(bytes, &e.to_string());
    let conn = Connection::open_in_memory().map_err(sq)?;
    conn.pragma_update(None, "hard_heap_limit", wanted)
        .map_err(sq)?;
    let set: i64 = conn
        .pragma_query_value(None, "hard_heap_limit", |r| r.get(0))
        .map_err(sq)?;
    if set == wanted {
        Ok(())
    } else {
        Err(refused(bytes, &format!("SQLite kept {set}")))
    }
}

fn refused(bytes: u64, why: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("cannot set the SQLite heap limit to {bytes} bytes: {why}"),
        "Report this as a bug.",
    )
}

/// Whether `e` is SQLite running out of memory: the heap limit reached.
pub(crate) fn is_nomem(e: &StoreError) -> bool {
    matches!(e, StoreError::Sqlite { source, .. }
        if source.sqlite_error_code() == Some(rusqlite::ErrorCode::OutOfMemory))
}

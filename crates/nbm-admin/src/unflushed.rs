//! Staged changes that may not be journaled yet. A change `front` makes (a disable, a role
//! removal, a passkey removal on the account page) reaches the journal only when admin next
//! flushes, and a store put back from a snapshot takes the unflushed rows of the store it
//! replaced with it. So admin keeps durable evidence that rows may be waiting:
//! `witness/<realm_id>.unflushed`, set before a marker that says `front` staged rows is
//! consumed and cleared once a flush leaves the outbox empty; `front`'s own marker in
//! `data/outbox-pending/` is the same evidence until then. `restore.finalise` treats either as
//! a gap the operator must accept, rather than reporting a complete journal.
use crate::paths::Paths;
use nbm_store::{Store, StoreError};
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::path::{Path, PathBuf};

/// The record's path.
pub(crate) fn record(paths: &Paths, id: &RealmId) -> PathBuf {
    paths.witness_dir().join(format!("{id}.unflushed"))
}

fn io(path: &Path, e: &std::io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{}: {e}", path.display()),
        "Check the witness directory permissions and disk space; admin retries.",
    )
}

fn sync_dir(dir: &Path) -> Result<(), NbmError> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io(dir, &e))
}

/// Records that staged rows of `id` may not be journaled yet (idempotent, durable).
///
/// # Errors
/// The record can't be written.
pub(crate) fn mark(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let path = record(paths, id);
    if path.symlink_metadata().is_ok() {
        return Ok(());
    }
    std::fs::File::create(&path)
        .and_then(|f| f.sync_all())
        .map_err(|e| io(&path, &e))?;
    sync_dir(&paths.witness_dir())
}

/// Removes the record (idempotent, durable).
///
/// # Errors
/// The record can't be removed.
pub(crate) fn clear(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let path = record(paths, id);
    match std::fs::remove_file(&path) {
        Ok(()) => sync_dir(&paths.witness_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(&path, &e)),
    }
}

/// After a flush of `store`: clears the record when the outbox is empty, sets it otherwise.
///
/// # Errors
/// The store can't be read, or the record can't be written.
pub(crate) fn settle(paths: &Paths, id: &RealmId, store: &mut Store) -> Result<(), NbmError> {
    let waiting = store.read_tx(|tx| {
        tx.query_row("SELECT EXISTS (SELECT 1 FROM journal_outbox)", [], |r| {
            r.get::<_, bool>(0)
        })
        .map_err(|e| StoreError::Sqlite {
            path: tx.path().map(PathBuf::from).unwrap_or_default(),
            source: e,
        })
    })?;
    if waiting {
        mark(paths, id)
    } else {
        clear(paths, id)
    }
}

/// Whether staged rows of `id` may not have reached the journal: the record, or a marker
/// `front` left that admin hasn't consumed yet.
pub(crate) fn pending(paths: &Paths, id: &RealmId) -> bool {
    let marker = paths.outbox_pending_dir().join(id.to_string());
    record(paths, id).symlink_metadata().is_ok() || marker.symlink_metadata().is_ok()
}

/// Takes `front`'s marker for `id` the way the flusher does: the record is made durable
/// before the marker goes, so the flush that follows settles it either way. A flush that
/// drains the outbox without taking the marker would leave it behind as evidence of rows
/// that are already journaled. No marker, nothing to do.
///
/// # Errors
/// The marker directory is refused, or the record or the marker can't be written or removed.
pub(crate) fn take_marker(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let dir = paths.outbox_pending_dir();
    let name = id.to_string();
    if dir.join(&name).symlink_metadata().is_err() {
        return Ok(());
    }
    let Some(d) = crate::shared_dir::SharedDir::open(&dir).map_err(|e| io(&dir, &e))? else {
        return Ok(());
    };
    mark(paths, id)?;
    let name = std::ffi::CString::new(name).map_err(|e| io(&dir, &e.into()))?;
    d.remove(&name)
        .map_err(|e| io(&dir.join(id.to_string()), &e))
}

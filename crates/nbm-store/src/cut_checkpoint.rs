//! A checkpoint cut short (a crash or power loss while it copies `-wal` frames into the main
//! file, in page order) leaves a main file that holds some new pages and some old ones, beside
//! a `-wal` that still holds every frame. Such a main file can fail its schema check on its
//! own, or carry the generation the frames hold, so it is never judged alone while frames are
//! present: its `meta` row says whose store it is, and a store whose row carries a generation
//! the caller trusts has the checkpoint finished under admin's own open, which checks the
//! store with its `-wal` before anything is copied.
use crate::admin_conn::{explain_interrupt, within};
use crate::error::StoreError;
use crate::open::open_store_keeping_wal;
use crate::wal_guard::{open_main_file, MAIN_FILE_LIMIT};
use nbm_types::RealmId;
use std::path::Path;

/// What the main file's `meta` row says, read without the schema check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainMeta {
    pub generation: [u8; 32],
    pub restore_epoch: Option<i64>,
}

/// The main file's `meta` row alone (`immutable=1`, no schema check), within
/// [`MAIN_FILE_LIMIT`]. A checkpoint writes whole pages, so the row is this store's from
/// before or after the checkpoint. When SQLite can't read the file (page 1 already points at
/// pages the checkpoint had not written yet), the row is read from `meta`'s own page, page 2,
/// where every store keeps it (`meta` is the first table the first schema creates).
///
/// # Errors
/// `Tampered` when the row isn't exactly one, names another realm or holds a generation that
/// isn't 32 bytes; `Io` when neither read finds it (read again on the next check).
pub fn main_file_meta(path: &Path, realm_id: &RealmId) -> Result<MainMeta, StoreError> {
    let read = within(MAIN_FILE_LIMIT, || read_meta(path, realm_id));
    match read {
        Ok(m) => Ok(m),
        Err(e @ StoreError::Tampered(_)) => Err(e),
        Err(e) => match crate::meta_page::read(path) {
            Some((id, gen, restore_epoch)) => checked(path, realm_id, id, gen, restore_epoch),
            None => Err(StoreError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::other(format!(
                    "its main file's meta row could not be read ({e}); it is read again on the next check"
                )),
            }),
        },
    }
}

fn checked(
    path: &Path,
    realm_id: &RealmId,
    id: String,
    gen: Vec<u8>,
    restore_epoch: Option<i64>,
) -> Result<MainMeta, StoreError> {
    let bad = |what: &str| {
        StoreError::Tampered(format!(
            "{}: its main file's meta row {what}",
            path.display()
        ))
    };
    if id != realm_id.to_string() {
        return Err(bad("names another realm"));
    }
    let generation = gen
        .try_into()
        .map_err(|_| bad("holds a generation that isn't 32 bytes"))?;
    Ok(MainMeta {
        generation,
        restore_epoch,
    })
}

fn read_meta(path: &Path, realm_id: &RealmId) -> Result<MainMeta, StoreError> {
    let conn = open_main_file(path)?;
    let rows = (|| {
        let err = |e| StoreError::sqlite(&conn, e);
        let mut stmt = conn
            .prepare("SELECT realm_id, data_generation, restore_epoch FROM meta LIMIT 2")
            .map_err(err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })
            .map_err(err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(err)
    })()
    .map_err(|e| explain_interrupt(path, e))?;
    let [(id, gen, restore_epoch)] = <[_; 1]>::try_from(rows).map_err(|_| {
        StoreError::Tampered(format!(
            "{}: its main file's meta row is not one row",
            path.display()
        ))
    })?;
    checked(path, realm_id, id, gen, restore_epoch)
}

/// Finishes a checkpoint cut short on the store at `path`: when its main file's `meta` row
/// carries one of `trusted`, the store is opened in place keeping its `-wal` (the open checks
/// the store with its frames, and a check that fails leaves both files as they are), then
/// checkpointed (`PASSIVE`, so a running `front` is never held up; every frame must move).
/// Returns whether it was; `false` leaves both files untouched.
///
/// # Errors
/// As [`main_file_meta`]; as `open_store_keeping_wal` and the checkpoint otherwise.
pub fn finish_cut_checkpoint(
    path: &Path,
    realm_id: &RealmId,
    trusted: &[[u8; 32]],
) -> Result<bool, StoreError> {
    let m = main_file_meta(path, realm_id)?;
    if !trusted.contains(&m.generation) {
        return Ok(false);
    }
    let store = open_store_keeping_wal(path, realm_id)?;
    let conn = store.conn();
    let (busy, log, done): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| StoreError::sqlite(conn, e))?;
    if busy != 0 || log != done {
        return Err(StoreError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(format!(
                "the checkpoint moved {done} of {log} frames; it is tried again on the next check"
            )),
        });
    }
    Ok(true)
}

#[cfg(test)]
#[path = "cut_checkpoint_tests.rs"]
mod tests;

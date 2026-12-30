//! A checkpoint cut short (a crash or power loss while it copies `-wal` frames into the main
//! file, in page order) leaves a main file that holds some new pages and some old ones, beside
//! a `-wal` that still holds every frame. Such a main file can fail its schema check on its
//! own, or carry the generation the frames hold, so it is never judged alone while frames are
//! present: its `meta` row says whose store it is, and a store whose row carries a generation
//! the caller trusts has the checkpoint finished under admin's own open, which checks the
//! store with its frames before anything is copied.
use crate::admin_conn::{explain_interrupt, within};
use crate::error::StoreError;
use crate::meta_page::on_page_two;
use crate::open::{open_store, OpenMode};
use crate::wal_guard::{open_main_file, MAIN_FILE_LIMIT};
use nbm_types::RealmId;
use std::path::Path;

/// What the main file's `meta` row says, read without the schema check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainMeta {
    pub generation: [u8; 32],
    pub restore_epoch: Option<i64>,
}

/// The main file's `meta` row alone, read from `meta`'s own page, page 2, without SQL: no
/// statement runs against a table of a main file whose schema hasn't been checked. A
/// checkpoint writes whole pages, so the row is this store's from before or after the
/// checkpoint. When the schema can be read (`immutable=1`, within [`MAIN_FILE_LIMIT`]) it must
/// root `meta` at page 2 and page 2 must hold the row; when it can't (page 1 already points
/// at pages the checkpoint had not written yet), page 2 alone answers.
///
/// # Errors
/// `Tampered` when the schema roots `meta` elsewhere, page 2 holds no row although the schema
/// reads, or the row names another realm or holds a generation that isn't 32 bytes; `Io` when
/// neither read finds it, or a connection on the store is open in this process (read again on
/// the next check).
pub fn main_file_meta(path: &Path, realm_id: &RealmId) -> Result<MainMeta, StoreError> {
    crate::wal_guard::regular_main_file(path)?;
    let schema = within(MAIN_FILE_LIMIT, || schema_roots_meta_at_two(path));
    if let Err(e @ StoreError::Tampered(_)) = schema {
        return Err(e);
    }
    match (crate::meta_page::read(path)?, schema) {
        (Some((id, gen, restore_epoch)), _) => checked(path, realm_id, id, gen, restore_epoch),
        (None, Ok(())) => Err(StoreError::Tampered(format!(
            "{}: its main file's schema reads but page 2 holds no meta row",
            path.display()
        ))),
        (None, Err(e)) => Err(StoreError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::other(format!(
                "its main file's meta row could not be read ({e}); it is read again on the next check"
            )),
        }),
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

/// Reads only `sqlite_master`, never a table of the store: `Ok` when it roots `meta` at page
/// 2, `Tampered` when it roots it elsewhere, any other error when it can't be read.
fn schema_roots_meta_at_two(path: &Path) -> Result<(), StoreError> {
    let conn = open_main_file(path, crate::wal_guard::MAIN_FILE_LIMIT)?;
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::sqlite(&conn, e))?;
    tx.execute_batch("PRAGMA writable_schema = RESET")
        .map_err(|e| StoreError::sqlite(&tx, e))?;
    on_page_two(&tx).map_err(|e| explain_interrupt(path, e))
}

/// Finishes a checkpoint cut short on the store at `path`: when its main file's `meta` row
/// carries one of `trusted`, the store is opened in place keeping its `-wal` (the open checks
/// the store with its frames, and a check that fails leaves both files as they are), then
/// checkpointed (`PASSIVE`, so a running `front` is never held up; every frame must move).
/// Returns whether it was; `false` leaves both files untouched.
///
/// # Errors
/// As [`main_file_meta`]; as `open_store` and the checkpoint otherwise.
pub fn finish_cut_checkpoint(
    path: &Path,
    realm_id: &RealmId,
    trusted: &[[u8; 32]],
) -> Result<bool, StoreError> {
    let m = main_file_meta(path, realm_id)?;
    if !trusted.contains(&m.generation) {
        return Ok(false);
    }
    let store = open_store(path, realm_id, OpenMode::Admin)?;
    // PASSIVE never empties the `-wal`, so the caller's re-check still sees the frames. Were
    // this ever a TRUNCATE, that caller's re-read of the main file, whatever the `-wal` holds
    // (`wal_verdict::finish_cut_checkpoint`), would be the only check left.
    if let Err(moved) = crate::wal_guard::run_checkpoint(store.conn(), "PASSIVE")? {
        let why = format!("{moved}; it is tried again on the next check");
        return Err(StoreError::io(path, std::io::Error::other(why)));
    }
    Ok(true)
}

#[cfg(test)]
#[path = "cut_checkpoint_tests.rs"]
mod tests;

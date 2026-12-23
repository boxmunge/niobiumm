//! A store's `-wal` belongs to it only while its main file carries the witness generation.
//! `admin` checkpoints (`TRUNCATE`) after every write of `data_generation` and before the
//! witness learns it, so the main file of a store admin wrote always holds the witness
//! generation. A put-back store's main file never does, and a `-wal` with frames beside it
//! is never opened in place, since opening the store would make its frames part of it.
//! An earlier release did not checkpoint there, so admin decides from a private copy
//! ([`fold_private_copy`]) whether such a `-wal` is the store's own.
use crate::admin_conn::{configure_admin_conn, explain_interrupt};
use crate::error::StoreError;
use crate::hot_journal::refuse_journal;
use crate::meta::{self, Meta};
use crate::open::{classify, refuse_leftover_sidecars, sidecar, verify, Store};
use crate::place::check_private_parent;
use nbm_types::RealmId;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::fs::File;
use std::path::Path;

/// The `data_generation` in the main file alone, ignoring any `-wal` (`immutable=1`), read
/// with admin's connection settings (views off, length limit, statement deadline) after the
/// schema check. The read takes no lock, so it can see a page `front` is checkpointing: only
/// a definite answer (a generation, or a `meta` row whose generation isn't 32 bytes) is
/// returned as such. Any other failure is read again, with a short growing pause, until the
/// read settles or [`MAIN_FILE_SETTLE`] has passed (a checkpoint rewrites the pages for
/// moments), and only then returned as an `Io` read error (never `Tampered`, and never a
/// SQLite verdict such as "malformed" that a caller could take for a finding).
///
/// # Errors
/// `Tampered` when `meta`'s generation isn't 32 bytes; `Io` when the main file could not be
/// read steadily.
pub fn main_file_generation(path: &Path, realm_id: &RealmId) -> Result<[u8; 32], StoreError> {
    let since = std::time::Instant::now();
    let mut pause = std::time::Duration::from_millis(1);
    loop {
        match read_main_generation(path, realm_id) {
            Err(e)
                if !matches!(e, StoreError::Tampered(_)) && since.elapsed() < MAIN_FILE_SETTLE =>
            {
                std::thread::sleep(pause);
                pause = pause
                    .saturating_mul(2)
                    .min(std::time::Duration::from_millis(50));
            }
            Err(StoreError::Tampered(why)) => return Err(StoreError::Tampered(why)),
            Err(e) => {
                return Err(StoreError::io(
                    path,
                    std::io::Error::other(format!(
                        "its main file could not be read steadily for {} ms ({e}); it is read again on the next check",
                        MAIN_FILE_SETTLE.as_millis()
                    )),
                ))
            }
            Ok(g) => return Ok(g),
        }
    }
}

/// How long an unreadable main file is read again before the failure is returned.
pub const MAIN_FILE_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);

fn read_main_generation(path: &Path, realm_id: &RealmId) -> Result<[u8; 32], StoreError> {
    let mut uri = String::from("file:");
    for c in path.to_string_lossy().chars() {
        match c {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3f"),
            '#' => uri.push_str("%23"),
            c => uri.push(c),
        }
    }
    uri.push_str("?immutable=1");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut conn = Connection::open_with_flags(&uri, flags).map_err(|e| StoreError::Sqlite {
        path: path.to_path_buf(),
        source: e,
    })?;
    configure_admin_conn(&mut conn)?;
    let read = (|| {
        let err = |e| StoreError::sqlite(&conn, e);
        let tx = conn.unchecked_transaction().map_err(err)?;
        verify(&tx, &realm_id.to_string(), &[]).map_err(|e| match e {
            StoreError::Tampered(why) => StoreError::io(
                path,
                std::io::Error::other(format!(
                    "the store's schema check failed ({why}); it is checked again on the next inspection"
                )),
            ),
            e => e,
        })?;
        // `verify` saw exactly one row; a generation that isn't a 32-byte blob reads as none.
        tx.query_row(
            "SELECT data_generation FROM meta \
             WHERE typeof(data_generation) = 'blob' AND length(data_generation) = 32 LIMIT 1",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(err)
    })();
    let gen = read
        .map_err(|e| explain_interrupt(path, e))?
        .ok_or_else(|| {
            StoreError::Tampered(format!(
                "{}: its main file holds a malformed generation",
                path.display()
            ))
        })?;
    gen.try_into().map_err(|_| {
        StoreError::Tampered(format!(
            "{}: its main file holds a malformed generation",
            path.display()
        ))
    })
}

/// Refuses a `-wal` with frames beside a store whose main file doesn't carry `witness_gen`
/// (`None`: there is no witness generation). An absent or empty `-wal` holds nothing.
///
/// # Errors
/// `Tampered` naming the `-wal`; `Sqlite` or `Io` when it can't be inspected (read again on
/// the next inspection).
pub fn refuse_foreign_wal(
    path: &Path,
    realm_id: &RealmId,
    witness_gen: Option<[u8; 32]>,
) -> Result<(), StoreError> {
    let wal = sidecar(path, "-wal");
    match std::fs::symlink_metadata(&wal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::io(&wal, e)),
        Ok(m) if m.file_type().is_file() && m.len() == 0 => return Ok(()),
        Ok(_) => {}
    }
    match main_file_generation(path, realm_id) {
        Ok(g) if Some(g) == witness_gen => Ok(()),
        Ok(_) | Err(StoreError::Tampered(_)) => Err(StoreError::Tampered(format!(
            "{} holds changes that don't belong to this store (its main file doesn't carry the generation the witness recorded); it was left as it is",
            wal.display()
        ))),
        Err(e) => Err(e),
    }
}

/// Opens a private copy of a store and its `-wal` (in admin's own work directory), with
/// admin's connection settings, the schema check and `integrity_check`; reads `meta` as the
/// `-wal` shows it, then checkpoints (`TRUNCATE`) and closes, so the copy's main file alone
/// holds that state and no sidecar is left. The caller decides from the returned `meta`
/// whether the `-wal` was the store's own.
///
/// # Errors
/// `Tampered` when the copy fails a check or a sidecar remains; `Sqlite` or `Io` otherwise.
pub fn fold_private_copy(copy: &Path, realm_id: &RealmId) -> Result<Meta, StoreError> {
    check_private_parent(copy)?;
    refuse_journal(copy)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut conn = Connection::open_with_flags(copy, flags).map_err(|e| StoreError::Sqlite {
        path: copy.to_path_buf(),
        source: e,
    })?;
    configure_admin_conn(&mut conn)?;
    let read = (|| {
        let err = |e| StoreError::sqlite(&conn, e);
        verify(&conn, &realm_id.to_string(), &[])?;
        let rows: Vec<String> = conn
            .prepare("PRAGMA integrity_check(1)")
            .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
            .map_err(err)?;
        if !matches!(rows.as_slice(), [only] if only == "ok") {
            return Err(StoreError::Tampered(format!(
                "integrity_check: {}",
                rows.into_iter().next().unwrap_or_default()
            )));
        }
        let tx = conn.unchecked_transaction().map_err(err)?;
        let m = meta::get(&tx)?;
        drop(tx);
        checkpoint(&conn)?;
        Ok(m)
    })();
    let m = read
        .map_err(|e| explain_interrupt(copy, e))
        .map_err(|e| classify(copy, e))?;
    conn.close().map_err(|(c, e)| StoreError::sqlite(&c, e))?;
    refuse_leftover_sidecars(copy, "copy")?;
    File::open(copy)
        .and_then(|f| f.sync_all())
        .map_err(|e| StoreError::io(copy, e))?;
    Ok(m)
}

fn checkpoint(conn: &Connection) -> Result<(), StoreError> {
    let (busy, log, done): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| StoreError::sqlite(conn, e))?;
    if busy != 0 || log != done {
        return Err(StoreError::sqlite(
            conn,
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                Some(format!(
                    "the checkpoint moved {done} of {log} frames; a reader held the rest"
                )),
            ),
        ));
    }
    Ok(())
}

impl Store {
    /// Moves every `-wal` frame into the main file and empties the `-wal`, so the main file
    /// alone holds what was committed (see the module doc).
    ///
    /// # Errors
    /// `Busy` as `Sqlite` when a reader kept the checkpoint from finishing.
    pub fn checkpoint_truncate(&self) -> Result<(), StoreError> {
        checkpoint(self.conn())
    }
}

#[cfg(test)]
#[path = "wal_guard_tests.rs"]
mod tests;

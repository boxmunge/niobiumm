//! A store's `-wal` belongs to it only while its main file carries the witness generation.
//! `admin` checkpoints (`TRUNCATE`) after every write of `data_generation` and before the
//! witness learns it, so the main file of a store admin wrote always holds the witness
//! generation. A put-back store's main file never does, and a `-wal` with frames beside it
//! was left by the store it replaced: it is refused, never read, since opening the store
//! would make its frames part of it.
use crate::error::StoreError;
use crate::open::{sidecar, Store};
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

/// The `data_generation` in the main file alone, ignoring any `-wal` (`immutable=1`).
///
/// # Errors
/// `Tampered` when the file is not a store whose `meta` can be read; `Sqlite` otherwise.
pub fn main_file_generation(path: &Path) -> Result<[u8; 32], StoreError> {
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
    let conn = Connection::open_with_flags(&uri, flags).map_err(|e| StoreError::Sqlite {
        path: path.to_path_buf(),
        source: e,
    })?;
    let gen: Vec<u8> = conn
        .query_row("SELECT data_generation FROM meta", [], |r| r.get(0))
        .map_err(|_| {
            StoreError::Tampered(format!(
                "{}: its main file holds no readable generation",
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
/// `Tampered` naming the `-wal`; `Io` when it can't be inspected.
pub fn refuse_foreign_wal(path: &Path, witness_gen: Option<[u8; 32]>) -> Result<(), StoreError> {
    let wal = sidecar(path, "-wal");
    match std::fs::symlink_metadata(&wal) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StoreError::io(&wal, e)),
        Ok(m) if m.file_type().is_file() && m.len() == 0 => return Ok(()),
        Ok(_) => {}
    }
    match main_file_generation(path) {
        Ok(g) if Some(g) == witness_gen => Ok(()),
        Ok(_) | Err(StoreError::Tampered(_)) => Err(StoreError::Tampered(format!(
            "{} holds changes beside a store that was put back, so it belongs to the store this one replaced; remove it and the -shm beside it, then start again",
            wal.display()
        ))),
        Err(e) => Err(e),
    }
}

impl Store {
    /// Moves every `-wal` frame into the main file and empties the `-wal`, so the main file
    /// alone holds what was committed (see the module doc).
    ///
    /// # Errors
    /// `Busy` as `Sqlite` when a reader kept the checkpoint from finishing.
    pub fn checkpoint_truncate(&self) -> Result<(), StoreError> {
        let conn = self.conn();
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
}

#[cfg(test)]
#[path = "wal_guard_tests.rs"]
mod tests;

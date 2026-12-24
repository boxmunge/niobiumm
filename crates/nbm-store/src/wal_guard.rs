//! A store's `-wal` belongs to it only while its main file carries the witness generation.
//! `admin` checkpoints (`TRUNCATE`) after every write of `data_generation` and before the
//! witness learns it, so the main file of a store admin wrote always holds the witness
//! generation. A put-back store's main file never does, and a `-wal` with frames beside it
//! is never opened in place, since opening the store would make its frames part of it.
use crate::admin_conn::{call_over, configure_admin_conn_with, explain_interrupt, within};
use crate::error::StoreError;
use crate::open::{sidecar, verify, Store};
use nbm_types::RealmId;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::path::Path;

/// The `data_generation` in the main file alone, ignoring any `-wal` (`immutable=1`), read
/// with admin's connection settings (views off, length limit, statement deadline) after the
/// schema check. The read takes no lock, so it can see a page `front` is checkpointing: only
/// a definite answer (a generation, or a `meta` row whose generation isn't 32 bytes) is
/// returned as such. Any other failure is read again, with a short growing pause, until the
/// read settles or [`MAIN_FILE_SETTLE`] has passed (a checkpoint rewrites the pages for
/// moments), and only then returned as an `Io` read error (never `Tampered`, and never a
/// SQLite verdict such as "malformed" that a caller could take for a finding). The whole
/// check, retries included, ends within [`MAIN_FILE_LIMIT`]: an honest schema and `meta`
/// read touches a few pages. Whether a failure that keeps coming back is a finding is the
/// caller's call (admin's `wal_verdict`).
///
/// # Errors
/// `Tampered` when `meta`'s generation isn't 32 bytes; `Io` when the main file could not be
/// read steadily.
pub fn main_file_generation(path: &Path, realm_id: &RealmId) -> Result<[u8; 32], StoreError> {
    within(MAIN_FILE_LIMIT, || settled_generation(path, realm_id))
}

fn settled_generation(path: &Path, realm_id: &RealmId) -> Result<[u8; 32], StoreError> {
    let since = std::time::Instant::now();
    let mut pause = std::time::Duration::from_millis(1);
    loop {
        match read_main_generation(path, realm_id) {
            Err(e)
                if !matches!(e, StoreError::Tampered(_))
                    && since.elapsed() < MAIN_FILE_SETTLE
                    && !call_over() =>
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

/// The most one check of a store's main file may take, retries included.
pub const MAIN_FILE_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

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
    configure_admin_conn_with(&mut conn, MAIN_FILE_LIMIT)?;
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
            "{} holds changes that don't belong to this store (its main file doesn't carry the generation the witness recorded); it was left as it is. Put the snapshot back without that -wal and run restore.finalise",
            wal.display()
        ))),
        Err(e) => Err(e),
    }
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

    /// Closing this connection leaves the `-wal` as it is (no checkpoint on close), so a
    /// caller can read what the frames hold before it decides to checkpoint them.
    ///
    /// # Errors
    /// `Sqlite` when the setting can't be made.
    pub fn keep_wal_on_close(&self) -> Result<(), StoreError> {
        self.conn()
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .map(drop)
            .map_err(|e| StoreError::sqlite(self.conn(), e))
    }
}

#[cfg(test)]
#[path = "wal_guard_tests.rs"]
mod tests;

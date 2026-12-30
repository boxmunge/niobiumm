//! A store's `-wal` belongs to it only while its main file carries the witness generation.
//! `admin` checkpoints (`TRUNCATE`) after every write of `data_generation` and before the
//! witness learns it, so the main file of a store admin wrote always holds the witness
//! generation. A put-back store's main file never does, and a `-wal` with frames beside it
//! is never opened in place, since opening the store would make its frames part of it.
use crate::admin_conn::{call_over, configure_admin_conn_with, explain_interrupt, within};
use crate::error::StoreError;
use crate::open::{sidecar, verify, Store};
use nbm_types::RealmId;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::path::Path;

/// The `data_generation` in the main file alone, ignoring any `-wal` (`immutable=1`), read
/// with admin's connection settings (views off, length limit, statement deadline) after the
/// schema check. The read takes no lock, so it can see a page `front` is checkpointing: only
/// a definite answer (a generation, or a `meta` row whose generation isn't 32 bytes) is
/// returned as such. Any other failure is read again, with a short growing pause, until the
/// read settles or [`MAIN_FILE_SETTLE`] has passed (a checkpoint rewrites the pages for
/// moments), and only then returned as an `Io` read error (never a SQLite verdict such as
/// "malformed" that a caller could take for a finding). A schema check that fails is a
/// finding only once it is stable: the same failure from reads at least [`MAIN_FILE_SETTLE`]
/// apart, with the file's device, inode, change time and length unchanged across them (a
/// checkpoint changes the change time). The whole check, retries included, ends within
/// [`MAIN_FILE_LIMIT`]: an honest schema and `meta` read touches a few pages.
///
/// # Errors
/// `Tampered` when `meta`'s generation isn't 32 bytes or the schema check fails stably; `Io`
/// when the main file could not be read steadily.
pub fn main_file_generation(path: &Path, realm_id: &RealmId) -> Result<[u8; 32], StoreError> {
    within(MAIN_FILE_LIMIT, || settled_generation(path, realm_id))
}

/// What a read of the main file was made against: device, inode, change time and length.
type FileKey = (u64, u64, i64, i64, u64);

fn file_key(path: &Path) -> Option<FileKey> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len()))
}

fn settled_generation(path: &Path, realm_id: &RealmId) -> Result<[u8; 32], StoreError> {
    let since = std::time::Instant::now();
    let mut pause = std::time::Duration::from_millis(1);
    // The file a failing schema check was first seen on, and when that read started.
    let mut mismatch: Option<(FileKey, std::time::Instant)> = None;
    loop {
        let started = std::time::Instant::now();
        let before = file_key(path);
        let failed = match read_main_generation(path, realm_id) {
            Ok(Ok(g)) => return Ok(g),
            Err(StoreError::Tampered(why)) => return Err(StoreError::Tampered(why)),
            Ok(Err(why)) => {
                let key = before.filter(|b| file_key(path).as_ref() == Some(b));
                match (key, mismatch) {
                    (Some(k), Some((first, at))) if k == first => {
                        if at.elapsed() >= MAIN_FILE_SETTLE {
                            return Err(StoreError::Tampered(format!(
                                "{}: the store's schema check failed on reads {} ms apart of an unchanged file ({why})",
                                path.display(),
                                MAIN_FILE_SETTLE.as_millis()
                            )));
                        }
                    }
                    (Some(k), _) => mismatch = Some((k, started)),
                    (None, _) => mismatch = None,
                }
                format!("the store's schema check failed ({why})")
            }
            Err(e) => {
                mismatch = None;
                e.to_string()
            }
        };
        // A failing schema check on an unchanged file is read once more after the settle time.
        let limit = if mismatch.is_some() {
            MAIN_FILE_SETTLE.saturating_mul(2)
        } else {
            MAIN_FILE_SETTLE
        };
        if since.elapsed() >= limit || call_over() {
            return Err(StoreError::io(
                path,
                std::io::Error::other(format!(
                    "its main file could not be read steadily for {} ms ({failed}); it is read again on the next check",
                    MAIN_FILE_SETTLE.as_millis()
                )),
            ));
        }
        std::thread::sleep(pause);
        pause = pause
            .saturating_mul(2)
            .min(std::time::Duration::from_millis(50));
    }
}

/// The most one check of a store's main file may take, retries included.
pub const MAIN_FILE_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long an unreadable main file is read again before the failure is returned.
pub const MAIN_FILE_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);

/// A connection that reads the main file alone (`immutable=1`: no lock, no `-wal`), with
/// admin's connection settings and a statement limit of `limit`.
pub(crate) fn open_main_file(
    path: &Path,
    limit: std::time::Duration,
) -> Result<Connection, StoreError> {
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
    let mut conn = Connection::open_with_flags(&uri, flags).map_err(crate::error::sq(path))?;
    configure_admin_conn_with(&mut conn, limit)?;
    Ok(conn)
}

/// One read of the main file: the generation, or (inner `Err`) why its schema check failed.
fn read_main_generation(
    path: &Path,
    realm_id: &RealmId,
) -> Result<Result<[u8; 32], String>, StoreError> {
    let conn = open_main_file(path, MAIN_FILE_LIMIT)?;
    let read = (|| {
        let err = |e| StoreError::sqlite(&conn, e);
        let tx = conn.unchecked_transaction().map_err(err)?;
        match verify(&tx, &realm_id.to_string(), &[]) {
            Err(StoreError::Tampered(why)) => return Ok(Err(why)),
            r => r?,
        }
        // `verify` saw exactly one row; a generation that isn't a 32-byte blob reads as none.
        tx.query_row(
            "SELECT data_generation FROM meta \
             WHERE typeof(data_generation) = 'blob' AND length(data_generation) = 32 LIMIT 1",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map(Ok)
        .map_err(err)
    })();
    let gen = match read.map_err(|e| explain_interrupt(path, e))? {
        Ok(gen) => gen,
        Err(why) => return Ok(Err(why)),
    };
    let gen = gen.ok_or_else(|| {
        StoreError::Tampered(format!(
            "{}: its main file holds a malformed generation",
            path.display()
        ))
    })?;
    gen.try_into().map(Ok).map_err(|_| {
        StoreError::Tampered(format!(
            "{}: its main file holds a malformed generation",
            path.display()
        ))
    })
}

/// The main file beside a `-wal` with frames is there as a regular file. Nothing may open the
/// name after any other answer: `Io` for a missing store, `Tampered` for anything else at the
/// name (a symbolic link, say), which no read of it settles.
///
/// # Errors
/// As above.
pub fn regular_main_file(path: &Path) -> Result<(), StoreError> {
    let not = || StoreError::Tampered(format!("{} is not a regular file", path.display()));
    match path.symlink_metadata() {
        Ok(m) if m.file_type().is_file() => Ok(()),
        Ok(_) => Err(not()),
        Err(e) => Err(StoreError::io(path, e)),
    }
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
    regular_main_file(path)?;
    match main_file_generation(path, realm_id) {
        Ok(g) if Some(g) == witness_gen => Ok(()),
        Ok(_) => Err(StoreError::Tampered(format!(
            "{} holds changes that don't belong to this store (its main file doesn't carry the generation the witness recorded); it was left as it is. Put the snapshot back without that -wal and run restore.finalise",
            wal.display()
        ))),
        Err(StoreError::Tampered(why)) => Err(StoreError::Tampered(format!(
            "{} was left as it is: the store's main file is not one this realm wrote ({why}). Put the snapshot back without that -wal and run restore.finalise",
            wal.display()
        ))),
        Err(e) => Err(e),
    }
}

/// Runs `PRAGMA wal_checkpoint(<mode>)`; the inner `Err` says how far a checkpoint that
/// didn't move every frame got.
pub(crate) fn run_checkpoint(
    conn: &Connection,
    mode: &str,
) -> Result<Result<(), String>, StoreError> {
    let (busy, log, done): (i64, i64, i64) = conn
        .query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|e| StoreError::sqlite(conn, e))?;
    let moved = format!("the checkpoint moved {done} of {log} frames");
    Ok(if busy != 0 || log != done {
        Err(moved)
    } else {
        Ok(())
    })
}

pub(crate) fn checkpoint(conn: &Connection) -> Result<(), StoreError> {
    run_checkpoint(conn, "TRUNCATE")?.map_err(|moved| {
        let busy = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY);
        let why = format!("{moved}; a reader held the rest");
        StoreError::sqlite(conn, rusqlite::Error::SqliteFailure(busy, Some(why)))
    })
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

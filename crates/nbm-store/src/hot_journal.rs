//! A store is always in WAL mode, so a rollback journal beside it was never written by this
//! code. SQLite plays back any `<store>-journal` it finds on a connection's first read, and
//! may then delete the super-journal that journal names. The store directory is writable by
//! `front`, so neither may ever happen here:
//!
//! - every open (both modes) refuses a `-journal` that is already there;
//! - an Admin open first takes a [`ReadGuard`]: a read-only connection holding a read
//!   transaction. A read-only connection refuses a hot journal instead of playing it back,
//!   and while the guard holds its shared lock no other connection in this process can take
//!   the exclusive lock that playback needs. The real connection makes its first read under
//!   the guard, so a journal that appears after the check is refused, never played back.
//! - still under the guard, the real connection must be in WAL mode. A connection in WAL
//!   mode never looks for a rollback journal again, so the guard can be released. A store
//!   in any other mode is refused rather than switched: switching reads the header again,
//!   outside the guard, and that read would play a journal back. `to_wal` switches such a
//!   store through a copy in a directory `front` can't reach.
use crate::error::StoreError;
use crate::open::sidecar;
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::time::Duration;

/// SQLITE_READONLY_ROLLBACK: a read-only connection found a hot journal.
const READONLY_ROLLBACK: i32 = 776;
/// How long the guard waits for a lock another process holds briefly.
const BUSY: Duration = Duration::from_millis(5000);

fn journal_present(j: &Path) -> StoreError {
    StoreError::Tampered(format!(
        "{} is present: a store never has a rollback journal, and none is played back",
        j.display()
    ))
}

/// Refuses a `<store>-journal` of any file type beside the store.
///
/// # Errors
/// `Tampered` when one is there; `Io` when it can't be looked up.
pub(crate) fn refuse_journal(path: &Path) -> Result<(), StoreError> {
    let j = sidecar(path, "-journal");
    match std::fs::symlink_metadata(&j) {
        Ok(_) => Err(journal_present(&j)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::io(&j, e)),
    }
}

/// Whether the main file's header says WAL mode (bytes 18 and 19 are both 2). A file too
/// short to hold them is not in WAL mode.
fn header_says_wal(path: &Path) -> Result<bool, StoreError> {
    use rustix::fs::{Mode, OFlags};
    let io = |e: std::io::Error| StoreError::io(path, e);
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io(e.into()))?;
    let mut header = [0u8; 20];
    match std::os::unix::fs::FileExt::read_exact_at(&std::fs::File::from(fd), &mut header, 0) {
        Ok(()) => Ok(header.get(18..20) == Some(&[2u8, 2][..])),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(io(e)),
    }
}

/// A store's main file says WAL mode from the moment it is switched, before any `-wal`
/// exists. A `-wal` or `-shm` beside a main file in any other mode was therefore not written
/// for it (a put-back file keeps the old store's sidecars), and SQLite would read that `-wal`
/// as part of it: refused, before any connection is opened.
///
/// # Errors
/// `Tampered` naming the sidecar; `Io` when a file can't be read.
pub(crate) fn refuse_wal_beside_rollback(path: &Path) -> Result<(), StoreError> {
    for suffix in ["-wal", "-shm"] {
        let side = sidecar(path, suffix);
        match std::fs::symlink_metadata(&side) {
            Ok(_) => {
                if header_says_wal(path)? {
                    return Ok(());
                }
                return Err(StoreError::Tampered(format!(
                    "{} is beside a store that is not in WAL mode, so it belongs to another file",
                    side.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::io(&side, e)),
        }
    }
    Ok(())
}

/// A read-only connection holding a read transaction on the store (see the module doc).
pub(crate) struct ReadGuard {
    // Held for its lock; dropping it ends the read transaction.
    held: Connection,
}

fn sq(path: &Path) -> impl Fn(rusqlite::Error) -> StoreError + '_ {
    move |source| StoreError::Sqlite {
        path: path.to_path_buf(),
        source,
    }
}

fn first_byte_read(conn: &Connection) -> rusqlite::Result<i64> {
    // `user_version` comes from the header: a read transaction without parsing the schema.
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
}

impl ReadGuard {
    /// The journal mode the guard's connection read from the store's header.
    ///
    /// # Errors
    /// `Sqlite` on failure.
    pub(crate) fn journal_mode(&self, path: &Path) -> Result<String, StoreError> {
        self.held
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(sq(path))
    }

    /// # Errors
    /// `Tampered` when a hot journal is beside the store; `Sqlite` otherwise.
    pub(crate) fn take(path: &Path) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(path, flags).map_err(sq(path))?;
        conn.busy_timeout(BUSY).map_err(sq(path))?;
        conn.execute_batch("BEGIN").map_err(sq(path))?;
        match first_byte_read(&conn) {
            Ok(_) => Ok(Self { held: conn }),
            Err(rusqlite::Error::SqliteFailure(f, _)) if f.extended_code == READONLY_ROLLBACK => {
                Err(journal_present(&sidecar(path, "-journal")))
            }
            Err(e) => Err(sq(path)(e)),
        }
    }
}

/// `conn`'s first read and its journal-mode check, made while `guard` is held, which is
/// released afterwards. A failure with a journal now beside the store is reported as
/// tampering.
///
/// # Errors
/// `Tampered` as above; `NotWal` when the store is not in WAL mode; `Sqlite` for any other
/// failure.
pub(crate) fn first_read(
    conn: &Connection,
    path: &Path,
    guard: ReadGuard,
) -> Result<(), StoreError> {
    conn.busy_timeout(BUSY).map_err(sq(path))?;
    let read = first_byte_read(conn)
        .and_then(|_| conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0)));
    drop(guard);
    match read {
        Ok(mode) if mode.eq_ignore_ascii_case("wal") => Ok(()),
        Ok(_) => Err(StoreError::NotWal(path.to_path_buf())),
        Err(e) => {
            refuse_journal(path)?;
            Err(sq(path)(e))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::open::create_store;
    use nbm_types::RealmId;

    const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

    /// A journal SQLite treats as hot, naming `super_journal` in its trailer.
    pub(crate) fn place_journal(path: &Path, super_journal: &Path) {
        let mut j = vec![0u8; 512];
        j[..8].copy_from_slice(&MAGIC);
        j[20..24].copy_from_slice(&512u32.to_be_bytes());
        j[24..28].copy_from_slice(&4096u32.to_be_bytes());
        let pages = std::fs::metadata(path).unwrap().len() / 4096;
        j[16..20].copy_from_slice(&u32::try_from(pages).unwrap().to_be_bytes());
        let name = super_journal.to_str().unwrap().as_bytes();
        j.extend_from_slice(name);
        j.extend_from_slice(&u32::try_from(name.len()).unwrap().to_be_bytes());
        let sum = name.iter().fold(0u32, |s, b| s.wrapping_add(u32::from(*b)));
        j.extend_from_slice(&sum.to_be_bytes());
        j.extend_from_slice(&MAGIC);
        std::fs::write(sidecar(path, "-journal"), j).unwrap();
    }

    /// A file SQLite accepts as `path`'s super-journal: the name pattern, and `path`'s journal
    /// listed inside.
    pub(crate) fn super_journal_for(path: &Path, dir: &Path) -> std::path::PathBuf {
        let target = dir.join("other-mj0123459ab");
        let mut listed = sidecar(path, "-journal")
            .into_os_string()
            .into_encoded_bytes();
        listed.push(0);
        std::fs::write(&target, listed).unwrap();
        target
    }

    fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(d.path()).unwrap();
        let path = dir.join("store.sqlite");
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        create_store(&path, &id, [7; 32]).unwrap();
        let target = super_journal_for(&path, &dir);
        (d, path, target)
    }

    fn rw(path: &Path) -> Connection {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Connection::open_with_flags(path, flags).unwrap()
    }

    #[test]
    fn without_a_guard_sqlite_plays_a_journal_back() {
        // The hazard the guard exists for: an ordinary first read consumes the journal and
        // deletes the super-journal it names.
        let (_d, path, target) = setup();
        place_journal(&path, &target);
        first_byte_read(&rw(&path)).unwrap();
        assert!(!target.exists() && !sidecar(&path, "-journal").exists());
    }

    #[test]
    fn a_journal_that_appears_under_the_guard_is_refused_not_played_back() {
        let (_d, path, target) = setup();
        let guard = ReadGuard::take(&path).unwrap();
        place_journal(&path, &target);
        let r = first_read(&rw(&path), &path, guard);
        assert!(matches!(r, Err(StoreError::Tampered(_))), "{r:?}");
        assert!(target.exists() && sidecar(&path, "-journal").exists());
    }

    #[test]
    fn the_guard_refuses_a_journal_already_there() {
        let (_d, path, target) = setup();
        place_journal(&path, &target);
        let r = ReadGuard::take(&path);
        assert!(matches!(r, Err(StoreError::Tampered(_))));
        assert!(target.exists() && sidecar(&path, "-journal").exists());
    }

    #[test]
    fn a_clean_store_opens_under_the_guard() {
        let (_d, path, _) = setup();
        let guard = ReadGuard::take(&path).unwrap();
        first_read(&rw(&path), &path, guard).unwrap();
    }
}

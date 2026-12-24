//! A store is always in WAL mode, so a rollback journal beside it was never written by this
//! code. SQLite plays back any `<store>-journal` it finds hot on a connection's first read
//! (and may then delete the super-journal that journal names), and it opens that name with a
//! blocking `open(2)` to look. The store directory is writable by `front`, so admin keeps
//! that name for itself: beside every store it opens, admin holds an empty, read-only file of
//! its own at `<store>-journal` (the *placeholder*).
//!
//! The store directory has the sticky bit (`data/realms/` is mode 3770, see `place`), so
//! nobody but admin can remove, rename or replace a file of admin's in it, and the
//! placeholder's mode lets nobody write it. No other process can therefore put a journal,
//! hot or a FIFO, at that name while the placeholder is there. SQLite takes an empty regular
//! file at a journal's name for no journal at all: it never opens, plays back or deletes the
//! placeholder, on admin's connections or on `front`'s. An
//! Admin open makes sure the placeholder is there before its connection is opened (see
//! [`ensure_placeholder`]) and that it is still there after, before the first read. Any other
//! file at the name is refused by every open, in both modes.
//!
//! [`ReadGuard`] and the header read remain for `to_wal`, which reads a put-back store that
//! is not in WAL mode.
use crate::error::StoreError;
use crate::open::sidecar;
use rusqlite::{Connection, OpenFlags};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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

/// The mode of admin's placeholder journal: readable by the store directory's group (so
/// `front`'s hot-journal test can read it), writable by nobody.
pub(crate) const PLACEHOLDER_MODE: u32 = 0o440;

fn owner_of_dir(path: &Path) -> Result<u32, StoreError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::symlink_metadata(dir)
        .map(|m| m.uid())
        .map_err(|e| StoreError::io(dir, e))
}

/// Whether `m` is the placeholder: an empty regular file of the directory's owner that
/// nobody may write.
///
/// Compatibility rule: from this release on, every later release accepts this file exactly
/// as admin creates it here (empty, the directory's owner, mode 0440) beside a store, in
/// both modes, and never reads it as a journal.
fn is_placeholder(m: &std::fs::Metadata, owner: u32) -> bool {
    m.file_type().is_file() && m.len() == 0 && m.uid() == owner && m.mode() & 0o222 == 0
}

/// What is at `<store>-journal`.
enum Journal {
    Absent,
    Placeholder,
    Other,
}

fn journal_at(path: &Path) -> Result<Journal, StoreError> {
    let j = sidecar(path, "-journal");
    match std::fs::symlink_metadata(&j) {
        Ok(m) if is_placeholder(&m, owner_of_dir(path)?) => Ok(Journal::Placeholder),
        Ok(_) => Ok(Journal::Other),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Journal::Absent),
        Err(e) => Err(StoreError::io(&j, e)),
    }
}

/// Refuses a `<store>-journal` of any file type beside the store, other than admin's
/// placeholder.
///
/// # Errors
/// `Tampered` when one is there; `Io` when it can't be looked up.
pub(crate) fn refuse_journal(path: &Path) -> Result<(), StoreError> {
    match journal_at(path)? {
        Journal::Absent | Journal::Placeholder => Ok(()),
        Journal::Other => Err(journal_present(&sidecar(path, "-journal"))),
    }
}

/// The placeholder is beside the store (checked again after a connection is opened).
///
/// # Errors
/// `Tampered` when anything else, or nothing, is at the name.
pub(crate) fn require_placeholder(path: &Path) -> Result<(), StoreError> {
    let j = sidecar(path, "-journal");
    match journal_at(path)? {
        Journal::Placeholder => Ok(()),
        Journal::Other => Err(journal_present(&j)),
        Journal::Absent => Err(StoreError::Tampered(format!(
            "{} went away while the store was being opened",
            j.display()
        ))),
    }
}

/// Makes `<store>-journal` admin's placeholder unless it already is: an empty file is made
/// under a fresh name in the store's directory and renamed over the name, which replaces
/// whatever else was there (a journal beside a WAL store is never the store's). A rename
/// can't replace a directory, so an empty directory at the name is removed first and one
/// with entries is refused. Idempotent. The caller has checked that the directory is
/// admin's (`check_store_place`).
///
/// # Errors
/// `Tampered` when a directory with entries is at the name; `Io` when the file can't be
/// made or moved.
pub(crate) fn ensure_placeholder(path: &Path) -> Result<(), StoreError> {
    let j = sidecar(path, "-journal");
    let found = journal_at(path)?;
    if matches!(found, Journal::Placeholder) {
        return Ok(());
    }
    if matches!(found, Journal::Other) {
        remove_empty_dir(&j)?;
    }
    let dir = j.parent().unwrap_or_else(|| Path::new("."));
    let io = |p: &Path, e: std::io::Error| StoreError::io(p, e);
    let mut tag = [0u8; 8];
    getrandom::fill(&mut tag).map_err(|e| io(dir, std::io::Error::other(e.to_string())))?;
    let hex: String = tag.iter().map(|b| format!("{b:02x}")).collect();
    // Named like admin's work entries, so start-up clears one an interruption left.
    let tmp = dir.join(format!(".admin-work.{hex}.journal"));
    let made = (|| {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PLACEHOLDER_MODE)
            .open(&tmp)?;
        let gid = std::fs::symlink_metadata(dir)?.gid();
        std::os::unix::fs::fchown(&f, None, Some(gid))?;
        f.set_permissions(std::fs::Permissions::from_mode(PLACEHOLDER_MODE))?;
        f.sync_all()?;
        std::fs::rename(&tmp, &j)
    })();
    if let Err(e) = made {
        let _ = std::fs::remove_file(&tmp);
        // A directory made at the name again after it was removed.
        if is_dir(&j) {
            return Err(dir_at_journal(&j));
        }
        return Err(io(&j, e));
    }
    if matches!(found, Journal::Other) {
        eprintln!(
            "store: {} was not admin's placeholder; it was replaced",
            j.display()
        );
    }
    require_placeholder(path)
}

fn is_dir(j: &Path) -> bool {
    std::fs::symlink_metadata(j).is_ok_and(|m| m.file_type().is_dir())
}

fn dir_at_journal(j: &Path) -> StoreError {
    StoreError::Tampered(format!(
        "{} is a directory with entries: a store never has a rollback journal, and admin's empty placeholder file can't replace it",
        j.display()
    ))
}

/// Removes an empty directory at the journal's name (admin owns the sticky store directory,
/// so it may remove any entry there); refuses one that has entries.
fn remove_empty_dir(j: &Path) -> Result<(), StoreError> {
    use rustix::fs::{unlinkat, AtFlags, CWD};
    if !is_dir(j) {
        return Ok(());
    }
    match unlinkat(CWD, j, AtFlags::REMOVEDIR) {
        Ok(()) => {
            eprintln!(
                "store: {} was an empty directory; it was removed",
                j.display()
            );
            Ok(())
        }
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(rustix::io::Errno::NOTEMPTY | rustix::io::Errno::EXIST) => Err(dir_at_journal(j)),
        Err(e) => Err(StoreError::io(j, e.into())),
    }
}

/// Whether the main file's header says WAL mode (bytes 18 and 19 are both 2). A file too
/// short to hold them is not in WAL mode. Read only while no connection on it is open in this
/// process (`open_conns`).
fn header_says_wal(path: &Path) -> Result<bool, StoreError> {
    crate::open_conns::read_outside_sqlite(path, || read_header(path))?
}

fn read_header(path: &Path) -> Result<bool, StoreError> {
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
/// For `to_wal` only: the header is read through a descriptor of admin's own, and closing any
/// descriptor of a file drops every SQLite lock this process holds on it, so it is read only
/// while no connection on the store is open in this process (`open_conns`). An ordinary open
/// never does this (its connection decides from the main file's generation, read through
/// SQLite, whether a `-wal` is the store's).
///
/// # Errors
/// `Tampered` naming the sidecar; `Io` when a file can't be read, or while a connection on
/// the store stays open (read again).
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
    /// Dropped after `held`: counts the connection for `open_conns`.
    _counted: crate::open_conns::Held,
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
    /// The store's size as SQLite reads it under the guard: page count times page size.
    ///
    /// # Errors
    /// `Sqlite` on failure; `Tampered` for a negative figure.
    pub(crate) fn bytes(&self, path: &Path) -> Result<u64, StoreError> {
        let q = |sql: &str| {
            self.held
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .map_err(sq(path))
        };
        let (pages, size) = (q("PRAGMA page_count")?, q("PRAGMA page_size")?);
        match (u64::try_from(pages), u64::try_from(size)) {
            (Ok(n), Ok(each)) => Ok(n.saturating_mul(each)),
            _ => Err(StoreError::Tampered(format!(
                "{}: {pages} pages of {size} bytes",
                path.display()
            ))),
        }
    }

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
        let counted = crate::open_conns::Held::new(path)?;
        let conn = Connection::open_with_flags(path, flags).map_err(sq(path))?;
        conn.busy_timeout(BUSY).map_err(sq(path))?;
        conn.execute_batch("BEGIN").map_err(sq(path))?;
        match first_byte_read(&conn) {
            Ok(_) => Ok(Self {
                held: conn,
                _counted: counted,
            }),
            Err(rusqlite::Error::SqliteFailure(f, _)) if f.extended_code == READONLY_ROLLBACK => {
                Err(journal_present(&sidecar(path, "-journal")))
            }
            Err(e) => Err(sq(path)(e)),
        }
    }
}

/// `conn`'s first read and its journal-mode check. The placeholder (module doc) is what keeps
/// this read from finding a journal.
///
/// # Errors
/// `Tampered` when something other than the placeholder is at the journal's name; `NotWal`
/// when the store is not in WAL mode; `Sqlite` for any other failure.
pub(crate) fn first_read(conn: &Connection, path: &Path) -> Result<(), StoreError> {
    conn.busy_timeout(BUSY).map_err(sq(path))?;
    let read = first_byte_read(conn)
        .and_then(|_| conn.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0)));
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
    fn the_header_is_read_only_while_no_connection_on_the_store_is_open() {
        let (_d, path, _target) = setup();
        std::fs::write(sidecar(&path, "-wal"), b"").unwrap();
        let held = crate::open_conns::Held::new(&path).unwrap();
        let r = refuse_wal_beside_rollback(&path);
        assert!(r.as_ref().is_err_and(crate::open_conns::is_busy), "{r:?}");
        drop(held);
        refuse_wal_beside_rollback(&path).unwrap();
    }

    #[test]
    fn a_put_back_store_is_copied_only_while_no_connection_on_it_is_open() {
        let (d, path, _target) = setup();
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let mut dest = std::fs::File::create(d.path().join("copy")).unwrap();
        let held = crate::open_conns::Held::new(&path).unwrap();
        let r = crate::to_wal::copy_unless_wal(&path, &id, &mut dest);
        assert!(r.as_ref().is_err_and(crate::open_conns::is_busy), "{r:?}");
        drop(held);
        // The store is in WAL mode: nothing to copy.
        assert!(crate::to_wal::copy_unless_wal(&path, &id, &mut dest)
            .unwrap()
            .is_none());
    }

    #[test]
    fn without_a_placeholder_sqlite_plays_a_journal_back() {
        // The hazard the placeholder exists for: an ordinary first read consumes the journal
        // and deletes the super-journal it names.
        let (_d, path, target) = setup();
        place_journal(&path, &target);
        first_byte_read(&rw(&path)).unwrap();
        assert!(!target.exists() && !sidecar(&path, "-journal").exists());
    }

    #[test]
    fn the_guard_refuses_a_journal_already_there() {
        let (_d, path, target) = setup();
        place_journal(&path, &target);
        let r = ReadGuard::take(&path);
        assert!(matches!(r, Err(StoreError::Tampered(_))));
        assert!(target.exists() && sidecar(&path, "-journal").exists());
    }

    fn mode_of(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    #[test]
    fn the_placeholder_is_made_once_and_kept() {
        let (_d, path, _) = setup();
        let j = sidecar(&path, "-journal");
        ensure_placeholder(&path).unwrap();
        let first = std::fs::symlink_metadata(&j).unwrap().ino();
        assert_eq!(mode_of(&j), PLACEHOLDER_MODE);
        ensure_placeholder(&path).unwrap();
        assert_eq!(std::fs::symlink_metadata(&j).unwrap().ino(), first);
        require_placeholder(&path).unwrap();
        refuse_journal(&path).unwrap();
    }

    #[test]
    fn a_planted_journal_or_fifo_is_replaced_by_the_placeholder() {
        let (_d, path, target) = setup();
        place_journal(&path, &target);
        assert!(matches!(
            refuse_journal(&path),
            Err(StoreError::Tampered(_))
        ));
        ensure_placeholder(&path).unwrap();
        require_placeholder(&path).unwrap();
        assert!(target.exists());
        let j = sidecar(&path, "-journal");
        std::fs::remove_file(&j).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&j)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(matches!(
            refuse_journal(&path),
            Err(StoreError::Tampered(_))
        ));
        ensure_placeholder(&path).unwrap();
        require_placeholder(&path).unwrap();
    }

    #[test]
    fn an_empty_directory_at_the_journal_name_is_replaced_and_a_full_one_refused() {
        let (_d, path, _) = setup();
        let j = sidecar(&path, "-journal");
        std::fs::create_dir(&j).unwrap();
        ensure_placeholder(&path).unwrap();
        require_placeholder(&path).unwrap();
        std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::remove_file(&j).unwrap();
        std::fs::create_dir(&j).unwrap();
        std::fs::write(j.join("x"), b"").unwrap();
        let r = ensure_placeholder(&path);
        assert!(
            matches!(&r, Err(StoreError::Tampered(m)) if m.contains("directory")),
            "{r:?}"
        );
        assert!(j.join("x").exists());
    }

    #[test]
    fn a_writable_or_non_empty_journal_is_not_the_placeholder() {
        let (_d, path, _) = setup();
        let j = sidecar(&path, "-journal");
        std::fs::write(&j, b"").unwrap();
        assert!(matches!(
            refuse_journal(&path),
            Err(StoreError::Tampered(_))
        ));
        std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o440)).unwrap();
        refuse_journal(&path).unwrap();
        std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::write(&j, b"x").unwrap();
        std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o440)).unwrap();
        assert!(matches!(
            refuse_journal(&path),
            Err(StoreError::Tampered(_))
        ));
    }

    #[test]
    fn sqlite_reads_a_populated_store_beside_the_placeholder_and_leaves_it() {
        let (_d, path, _) = setup();
        ensure_placeholder(&path).unwrap();
        for conn in [
            rw(&path),
            Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap(),
        ] {
            first_byte_read(&conn).unwrap();
            conn.query_row("SELECT count(rowid) FROM meta", [], |r| r.get::<_, i64>(0))
                .unwrap();
        }
        let mut w = rw(&path);
        w.transaction().unwrap().commit().unwrap();
        w.execute_batch("UPDATE meta SET journal_head_seq = journal_head_seq")
            .unwrap();
        drop(w);
        require_placeholder(&path).unwrap();
    }

    #[test]
    fn an_empty_main_file_beside_the_placeholder_reads_harmlessly() {
        // SQLite deletes a journal beside a database of no pages, but it takes an empty
        // regular file at the journal's name for no journal at all, so it neither opens nor
        // deletes the placeholder: not for admin (who could), and not where the delete would
        // be refused (another user in the sticky directory, modelled here by a directory
        // nobody may change).
        let d = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(d.path()).unwrap();
        let path = dir.join("empty.sqlite");
        std::fs::write(&path, b"").unwrap();
        ensure_placeholder(&path).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let read = first_byte_read(&rw(&path));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        read.unwrap();
        require_placeholder(&path).unwrap();
        first_byte_read(&rw(&path)).unwrap();
        require_placeholder(&path).unwrap();
    }
}

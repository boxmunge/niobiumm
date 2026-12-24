//! A store that is not in WAL mode (a snapshot taken by an earlier version, put back) is
//! never switched in place: switching reads the header again outside the read guard (see
//! `hot_journal`). Instead admin copies it, under the guard, into a directory only admin can
//! reach, switches and checks the copy there, and renames it over the store. This module
//! holds the store halves of that: reading such a store without a write connection, the
//! guarded copy, and the switch of the copy. Every connection gets admin's settings
//! (`admin_conn`) before it reads the file.
use crate::admin_conn::{configure_admin_conn, explain_interrupt};
use crate::error::StoreError;
use crate::hot_journal::{
    ensure_placeholder, refuse_journal, refuse_wal_beside_rollback, ReadGuard,
};
use crate::meta::{self, Meta};
use crate::open::{check_regular, classify, refuse_leftover_sidecars, verify};
use crate::place::{check_private_parent, check_store_place};
use nbm_types::fsutil::FileId;
use nbm_types::RealmId;
use rusqlite::{Connection, OpenFlags};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

fn ro_flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

fn sq(path: &Path) -> impl Fn(rusqlite::Error) -> StoreError + '_ {
    move |source| StoreError::Sqlite {
        path: path.to_path_buf(),
        source,
    }
}

/// Whether something other than admin's placeholder (`hot_journal`) is at the journal's name
/// beside the store at `path`.
///
/// # Errors
/// `Io` when the name can't be looked up.
pub fn foreign_journal(path: &Path) -> Result<bool, StoreError> {
    match refuse_journal(path) {
        Ok(()) => Ok(false),
        Err(StoreError::Tampered(_)) => Ok(true),
        Err(e) => Err(e),
    }
}

/// A read-only connection with admin's settings.
fn read_only(path: &Path) -> Result<Connection, StoreError> {
    let mut conn = Connection::open_with_flags(path, ro_flags()).map_err(sq(path))?;
    configure_admin_conn(&mut conn)?;
    Ok(conn)
}

/// Takes the guard on a store with no journal beside it; `None` when it is in WAL mode.
fn guard_unless_wal(path: &Path) -> Result<Option<ReadGuard>, StoreError> {
    check_store_place(path)?;
    ensure_placeholder(path)?;
    refuse_wal_beside_rollback(path)?;
    check_regular(path)?;
    let guard = ReadGuard::take(path).map_err(|e| classify(path, e))?;
    if guard.journal_mode(path)?.eq_ignore_ascii_case("wal") {
        return Ok(None);
    }
    Ok(Some(guard))
}

/// The verified `meta` of a store that is not in WAL mode, read through read-only
/// connections only (a read-only connection never plays a journal back). `None` when the
/// store is in WAL mode, where [`crate::open_store`] reads it.
///
/// # Errors
/// `Tampered` / `TooNew` as an Admin open; `Io` / `Sqlite` otherwise.
pub fn meta_unless_wal(path: &Path, realm_id: &RealmId) -> Result<Option<Meta>, StoreError> {
    let Some(_guard) = guard_unless_wal(path)? else {
        return Ok(None);
    };
    let conn = read_only(path)?;
    let tx = conn.unchecked_transaction().map_err(sq(path))?;
    let read = verify(&tx, &realm_id.to_string(), &[]).and_then(|()| meta::get(&tx));
    read.map(Some)
        .map_err(|e| explain_interrupt(path, e))
        .map_err(|e| classify(path, e))
}

/// The size of a store that is not in WAL mode (page count times page size), read under the
/// read guard before anything copies it; `None` when the store is in WAL mode.
///
/// # Errors
/// As [`meta_unless_wal`]'s guard.
pub fn bytes_unless_wal(path: &Path) -> Result<Option<u64>, StoreError> {
    let Some(guard) = guard_unless_wal(path)? else {
        return Ok(None);
    };
    guard.bytes(path).map(Some)
}

/// Copies a store that is not in WAL mode into `dest`, byte for byte, while the read guard
/// keeps every writer out, after checking its schema. Returns the source's [`FileId`] as it
/// was copied, or `None` (nothing copied) when the store is in WAL mode. The main file is
/// read through a descriptor of admin's own, so the whole copy runs while no other
/// connection on the store is open in this process (`open_conns`): the guard and that
/// descriptor are both closed before another can open.
///
/// # Errors
/// `Tampered` / `TooNew` as an Admin open; `Io` / `Sqlite` otherwise, `Io` also while a
/// connection on the store stays open (read again).
pub fn copy_unless_wal(
    path: &Path,
    realm_id: &RealmId,
    dest: &mut File,
) -> Result<Option<FileId>, StoreError> {
    crate::open_conns::read_outside_sqlite(path, || copy_guarded(path, realm_id, dest))?
}

fn copy_guarded(
    path: &Path,
    realm_id: &RealmId,
    dest: &mut File,
) -> Result<Option<FileId>, StoreError> {
    let Some(guard) = guard_unless_wal(path)? else {
        return Ok(None);
    };
    {
        let conn = read_only(path)?;
        let tx = conn.unchecked_transaction().map_err(sq(path))?;
        verify(&tx, &realm_id.to_string(), &[])
            .map_err(|e| explain_interrupt(path, e))
            .map_err(|e| classify(path, e))?;
    }
    let io = |e| StoreError::io(path, e);
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| io(e.into()))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| io(e.into()))?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(StoreError::Tampered(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let id = file_id(&st).map_err(io)?;
    let mut src = File::from(fd);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = src.read(&mut buf).map_err(io)?;
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            break;
        };
        dest.write_all(chunk).map_err(io)?;
        if crate::admin_conn::call_over() {
            return Err(io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the copy did not finish in the time it has",
            )));
        }
    }
    dest.sync_all().map_err(io)?;
    drop(guard);
    Ok(Some(id))
}

/// A file's [`FileId`] from a `stat` of it, which admin compares with another taken the same
/// way (`fstat` of the copied descriptor, `fstatat` of the name, which opens nothing).
///
/// # Errors
/// `InvalidData` when a field is out of range.
pub fn file_id(st: &rustix::fs::Stat) -> std::io::Result<FileId> {
    fn wide<T: TryInto<i64>>(v: T) -> std::io::Result<i64> {
        v.try_into().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "stat field out of range")
        })
    }
    let unsigned = |v: i64| {
        u64::try_from(v).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "stat field out of range")
        })
    };
    #[allow(clippy::useless_conversion)]
    Ok(FileId::from_parts(
        (
            unsigned(wide(st.st_dev)?)?,
            u64::try_from(st.st_ino).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "stat field out of range")
            })?,
        ),
        unsigned(wide(st.st_size)?)?,
        (wide(st.st_mtime)?, wide(st.st_mtime_nsec)?),
        (wide(st.st_ctime)?, wide(st.st_ctime_nsec)?),
    ))
}

/// Checks the copy at `copy` (schema hash, `meta`, `PRAGMA integrity_check`), puts it in
/// WAL mode and closes it, which leaves it one file, then fsyncs it. `copy` must be in a
/// directory nobody else can add files to: switching writes through a rollback journal
/// beside it, so that directory is checked first, and the switch refuses a journal already
/// there.
///
/// # Errors
/// `Io` when the directory is shared; `Tampered` / `TooNew` when the copy fails a check;
/// `Io` / `Sqlite` otherwise.
pub fn switch_copy(copy: &Path, realm_id: &RealmId) -> Result<(), StoreError> {
    check_private_parent(copy)?;
    refuse_journal(copy)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut conn = Connection::open_with_flags(copy, flags).map_err(sq(copy))?;
    configure_admin_conn(&mut conn)?;
    let checked = (|| {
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
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
            .map_err(err)?;
        if mode.eq_ignore_ascii_case("wal") {
            Ok(())
        } else {
            Err(StoreError::Tampered(format!(
                "journal_mode is {mode}, not wal"
            )))
        }
    })();
    checked
        .map_err(|e| explain_interrupt(copy, e))
        .map_err(|e| classify(copy, e))?;
    conn.close().map_err(|(c, e)| StoreError::sqlite(&c, e))?;
    refuse_leftover_sidecars(copy, "copy")?;
    File::open(copy)
        .and_then(|f| f.sync_all())
        .map_err(|e| StoreError::io(copy, e))
}

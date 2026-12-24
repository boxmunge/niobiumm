//! A self-contained copy of a store with a fresh data generation (export.snapshot).
use crate::error::StoreError;
use crate::meta::{self, Head};
use crate::open::{refuse_leftover_sidecars, sidecar, verify, Store};
use nbm_types::{ErrorCode, NbmError};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

const SNAPSHOT_MODE: u32 = 0o640;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotCopy {
    pub store_schema: u32,
}

/// Copies `src` with SQLite's online backup API into `dest` (created new: mode 0640,
/// fails if it exists), re-verifies the copy (schema hash, `meta.realm_id`), then in the
/// copy sets `data_generation = generation` and `attested_head = attested`, puts it in WAL
/// mode (the only mode admin opens a store in), closes it, which checkpoints the WAL into
/// the file and leaves one self-contained file, and fsyncs it.
/// On any error `dest` is removed.
///
/// # Errors
/// `Io` when `dest` exists or can't be written, `Tampered` when the copy fails
/// verification, `Sqlite` otherwise.
pub fn write_snapshot(
    src: &Store,
    dest: &Path,
    generation: [u8; 32],
    attested: Option<Head>,
) -> Result<SnapshotCopy, StoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SNAPSHOT_MODE)
        .open(dest)
        .map_err(|e| StoreError::io(dest, e))?;
    let built = build(src, dest, generation, attested);
    if built.is_err() {
        for p in [
            dest.to_path_buf(),
            sidecar(dest, "-wal"),
            sidecar(dest, "-shm"),
            sidecar(dest, "-journal"),
        ] {
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // A partial snapshot left behind matters more than the original failure.
                Err(e) => return Err(StoreError::io(&p, e)),
            }
        }
    }
    built
}

/// How many times the data it holds a file may read as. A file whose length runs past it is
/// mostly holes, which a store never is.
const DATA_ALLOWANCE: u64 = 4;

/// The most extents [`data_bytes`] walks before it counts the rest of a file as [`Rest`] says.
const MAX_EXTENTS: usize = 4_096;

/// How [`data_bytes`] counts the rest of a file past [`MAX_EXTENTS`] extents: the caller
/// chooses the direction its bound may be wrong in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rest {
    /// As data, so the measure is never less than the file holds: for a bound that allows.
    Data,
    /// As no data, so the measure is never more than the file holds: for a bound that
    /// refuses.
    NoData,
}

/// The bytes of the file at `path` that are not holes, measured with `SEEK_DATA` and
/// `SEEK_HOLE`, so a filesystem that compresses what it stores, or counts its allocation
/// late, measures a store by what it holds. A filesystem that stores an all-zero block as a
/// hole counts that block as none. `0` for a file that doesn't exist. After
/// [`MAX_EXTENTS`] extents the rest of the file counts as `rest` says, so the walk stays
/// short.
///
/// # Errors
/// `Io` when the file can't be opened or measured, `Tampered` when it is not a regular file
/// (it is neither read nor seeked).
pub fn data_bytes(path: &Path, rest: Rest) -> Result<u64, StoreError> {
    data_bytes_within(path, MAX_EXTENTS, rest)
}

fn data_bytes_within(path: &Path, max_extents: usize, rest: Rest) -> Result<u64, StoreError> {
    use rustix::fs::{FileType, Mode, OFlags, SeekFrom};
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(0),
        Err(e) => return Err(StoreError::io(path, e.into())),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| StoreError::io(path, e.into()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(StoreError::Tampered(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let len = u64::try_from(st.st_size).unwrap_or(0);
    let (mut at, mut data) = (0u64, 0u64);
    for _ in 0..max_extents {
        if at >= len {
            return Ok(data);
        }
        let start = match rustix::fs::seek(&fd, SeekFrom::Data(at)) {
            Ok(s) => s,
            // No data past `at`: the rest is a hole.
            Err(rustix::io::Errno::NXIO) => return Ok(data),
            Err(e) => return Err(StoreError::io(path, e.into())),
        };
        let end = rustix::fs::seek(&fd, SeekFrom::Hole(start))
            .map_err(|e| StoreError::io(path, e.into()))?
            .min(len);
        data = data.saturating_add(end.saturating_sub(start));
        if end <= at {
            return Ok(data);
        }
        at = end;
    }
    Ok(match rest {
        Rest::Data => data.saturating_add(len.saturating_sub(at)),
        Rest::NoData => data,
    })
}

/// The bytes a file can really hold: its length, but no more than `DATA_ALLOWANCE` times the
/// data it holds, so a file extended with holes counts as what it holds.
fn held_bytes(path: &Path) -> Result<u64, StoreError> {
    let len = match fs::symlink_metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(StoreError::io(path, e)),
    };
    Ok(len.min(data_bytes(path, Rest::Data)?.saturating_mul(DATA_ALLOWANCE)))
}

/// The most pages the store's main file and `-wal` together can hold, counted from the data
/// they hold, not their length alone. A store that says it has more is refused before
/// anything is copied, with the retryable `store_settling`: it reads like a store's files
/// changing under the count, or a filesystem that reports its data unusually, not like a
/// store that failed its checks.
fn most_pages(src: &Store) -> Result<u64, StoreError> {
    let conn = src.conn();
    let path = conn
        .path()
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    let bytes = held_bytes(&path)?.saturating_add(held_bytes(&sidecar(&path, "-wal"))?);
    let (pages, size): (i64, i64) = src.read_tx(|tx| {
        let q = |sql: &str| {
            tx.query_row(sql, [], |r| r.get::<_, i64>(0))
                .map_err(|e| StoreError::sqlite(tx, e))
        };
        Ok((q("PRAGMA page_count")?, q("PRAGMA page_size")?))
    })?;
    let size = u64::try_from(size)
        .ok()
        .filter(|s| *s > 0)
        .ok_or_else(|| StoreError::Tampered(format!("{}: page size {size}", path.display())))?;
    let most = bytes.checked_div(size).unwrap_or(0).saturating_add(1);
    if u64::try_from(pages).map_or(true, |p| p > most) {
        return Err(StoreError::Refused(NbmError::new(
            ErrorCode::StoreSettling,
            Some("/args/realm".into()),
            format!(
                "{}: the store says it has {pages} pages of {size} bytes, more than the {bytes} bytes of data its files hold, so nothing was copied. This happens while the store's files are changing under the count, and a retry usually passes.",
                path.display()
            ),
            "Retry export.snapshot up to 3 times, 10 seconds apart. If it is still refused, tell the owner: the data filesystem reports the store's files as mostly holes.",
        )));
    }
    Ok(most)
}

fn build(
    src: &Store,
    dest: &Path,
    generation: [u8; 32],
    attested: Option<Head>,
) -> Result<SnapshotCopy, StoreError> {
    // The umask may have trimmed the creation mode.
    fs::set_permissions(dest, fs::Permissions::from_mode(SNAPSHOT_MODE))
        .map_err(|e| StoreError::io(dest, e))?;
    let mut dst = Connection::open_with_flags(
        dest,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| StoreError::Sqlite {
        path: dest.to_path_buf(),
        source: e,
    })?;
    let err = |e| StoreError::sqlite(&dst, e);
    dst.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(err)?;
    dst.busy_timeout(std::time::Duration::from_millis(5000))
        .map_err(err)?;
    // The copy stops at the pages the source's files can hold, so it never writes more than
    // the store's real size, whatever the source's header or `-wal` claims.
    let most = most_pages(src)?;
    dst.pragma_update(
        None,
        "max_page_count",
        i64::try_from(most).unwrap_or(i64::MAX),
    )
    .map_err(|e| StoreError::sqlite(&dst, e))?;
    {
        let backup =
            Backup::new(src.conn(), &mut dst).map_err(|e| StoreError::sqlite(src.conn(), e))?;
        let step = backup
            .step(-1)
            .map_err(|e| StoreError::sqlite(src.conn(), e))?;
        if step != StepResult::Done {
            // Busy, Locked or More: the copy is incomplete, which is not tampering.
            let code = match step {
                StepResult::Locked => rusqlite::ffi::SQLITE_LOCKED,
                _ => rusqlite::ffi::SQLITE_BUSY,
            };
            return Err(StoreError::sqlite(
                src.conn(),
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(code),
                    Some(format!("backup did not complete: {step:?}")),
                ),
            ));
        }
    }
    verify(&dst, src.realm_id(), src.extra_hashes())?;
    let store_schema = {
        let tx = dst
            .unchecked_transaction()
            .map_err(|e| StoreError::sqlite(&dst, e))?;
        meta::set_snapshot_identity(&tx, generation, attested)?;
        let schema = meta::get(&tx)?.store_schema;
        tx.commit().map_err(|e| StoreError::sqlite(&dst, e))?;
        schema
    };
    let mode: String = dst
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .map_err(|e| StoreError::sqlite(&dst, e))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Tampered(format!(
            "snapshot journal_mode is {mode}, not wal"
        )));
    }
    dst.close().map_err(|(c, e)| StoreError::sqlite(&c, e))?;
    refuse_leftover_sidecars(dest, "snapshot")?;
    OpenOptions::new()
        .write(true)
        .open(dest)
        .and_then(|f| f.sync_all())
        .map_err(|e| StoreError::io(dest, e))?;
    Ok(SnapshotCopy { store_schema })
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;

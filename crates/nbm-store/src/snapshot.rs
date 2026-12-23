//! A self-contained copy of a store with a fresh data generation (export.snapshot).
use crate::error::StoreError;
use crate::meta::{self, Head};
use crate::open::{sidecar, verify, Store};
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
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = sidecar(dest, suffix);
        if p.exists() {
            return Err(StoreError::Tampered(format!(
                "{} remains after the snapshot closed",
                p.display()
            )));
        }
    }
    OpenOptions::new()
        .write(true)
        .open(dest)
        .and_then(|f| f.sync_all())
        .map_err(|e| StoreError::io(dest, e))?;
    Ok(SnapshotCopy { store_schema })
}

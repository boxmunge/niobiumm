//! A store's `-wal` and `-shm`. SQLite opens both with `O_CREAT`, which the kernel refuses
//! (`fs.protected_regular=2`) in the sticky store directory for a file owned by neither the
//! caller nor the directory's owner, and SQLite then quietly falls back to read-only. So
//! only `admin` (the directory's owner) makes them, on its first read of a WAL-mode store; no
//! connection ever removes them ([`keep_side_files`]); and `front` opens a store only once
//! both are there ([`check_regular`] with `sides`). Nothing folds the `-wal` when a
//! connection closes: admin checkpoints explicitly, and checks the result, wherever the main
//! file must stand alone, and once more for each flushed realm on its way out.
use crate::error::StoreError;
use crate::open::sidecar;
use rusqlite::config::DbConfig;
use rusqlite::Connection;
use std::io::{Error, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Refuses a store that still has a `-wal`, `-shm` or `-journal` file beside it after its
/// connection closed; `what` names the closed file in the message.
pub(crate) fn refuse_leftover_sidecars(path: &Path, what: &str) -> Result<(), StoreError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = sidecar(path, suffix);
        if p.symlink_metadata().is_ok() {
            return Err(StoreError::Tampered(format!(
                "{} remains after the {what} closed",
                p.display()
            )));
        }
    }
    Ok(())
}

/// Spec §2.2 step 1: the store, and its `-wal` and `-shm` if present (`sides`: required),
/// are regular files; the `-wal` and `-shm` also have one name each and are the store
/// directory's owner's.
///
/// A missing side file is `Io` `NotFound`; one owned by anyone else is `Io`
/// `PermissionDenied` naming the `chown` that fixes it. Both are read again on the next
/// open, so the realm comes back by itself once admin has made them or the owner is fixed.
pub(crate) fn check_regular(path: &Path, sides: bool) -> Result<(), StoreError> {
    let owner = crate::hot_journal::owner_of_dir(path)?;
    #[cfg(feature = "test-hooks")]
    let owner = Some(SIDE_FILE_OWNER.load(std::sync::atomic::Ordering::Relaxed))
        .filter(|u| *u != 0)
        .unwrap_or(owner);
    for (p, side) in [
        (path.to_path_buf(), false),
        (sidecar(path, "-wal"), true),
        (sidecar(path, "-shm"), true),
    ] {
        let io = |kind: ErrorKind, why: String| Err(StoreError::io(&p, Error::new(kind, why)));
        match std::fs::symlink_metadata(&p) {
            Ok(m) if !m.file_type().is_file() || (side && m.nlink() != 1) => {
                let what = format!("is not a regular file with one name ({} names)", m.nlink());
                return Err(StoreError::Tampered(format!("{} {what}", p.display())));
            }
            Ok(m) if side && m.uid() != owner => {
                return io(ErrorKind::PermissionDenied, format!(
                    "owned by uid {}, not by the store directory's owner (uid {owner}), so SQLite can only read it; with the containers stopped, chown it to uid {owner}",
                    m.uid()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound && side && !sides => {}
            Err(e) if e.kind() == ErrorKind::NotFound && side => {
                return io(
                    e.kind(),
                    "admin has not opened the store since it was put in place".into(),
                )
            }
            Err(e) => return Err(StoreError::io(&p, e)),
        }
    }
    Ok(())
}

/// Test hook (0: off): the owner side files must have, as if another user had made them.
#[cfg(feature = "test-hooks")]
pub static SIDE_FILE_OWNER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The length SQLite cuts a store's `-wal` back to once a checkpoint has moved every frame
/// and a writer starts it again (`journal_size_limit`): the `-wal` is truncated, never
/// removed. A quarter of the 256 MiB past which admin refuses to open a store, and many
/// times what front's writes leave between automatic checkpoints (about 4 MiB), so ordinary
/// use never truncates and a `-wal` a long-held reader let grow comes back down by itself.
pub const WAL_KEPT_BYTES: i64 = 64 << 20;

/// Closing `conn` never checkpoints, so it never removes the store's `-wal` and `-shm`; and
/// SQLite holds the `-wal` to [`WAL_KEPT_BYTES`]. Set on every connection to a store in place
/// right after it opens, before anything can fail; a copy that must end as one file keeps
/// SQLite's default.
pub(crate) fn keep_side_files(conn: &Connection) -> rusqlite::Result<()> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.pragma_update(None, "journal_size_limit", WAL_KEPT_BYTES)
}

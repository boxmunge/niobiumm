//! Where `admin` opens, builds and switches stores.
//!
//! An Admin open checks a store's path, takes the read guard on it, then opens the real
//! connection on it (see `hot_journal`). That is one file throughout only if nobody else can
//! remove or rename the store's name in between, so the directory must be admin's and either
//! have the sticky bit or be writable by nobody else, and the store must be admin's file.
//! `admin` gives `data/realms/` the sticky bit at start-up for that reason: `front` can still
//! add its `-wal` and `-shm` there, but can't remove or replace a file of admin's.
//!
//! A store is built (created, or switched to WAL mode) only in a directory nobody else can
//! add files to, so no file another process places beside it is ever read as its journal.
use crate::error::StoreError;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const STICKY: u32 = 0o1000;
const OTHERS_WRITE: u32 = 0o022;

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn refused(path: &Path, why: String) -> StoreError {
    StoreError::io(path, io::Error::new(io::ErrorKind::PermissionDenied, why))
}

/// The metadata of the directory holding `path`; a symbolic link there is reported as one.
fn dir_meta(path: &Path) -> Result<fs::Metadata, StoreError> {
    let dir = parent(path);
    let m = fs::symlink_metadata(dir).map_err(|e| StoreError::io(dir, e))?;
    if m.file_type().is_symlink() {
        return Err(StoreError::SymlinkedPath(path.to_path_buf()));
    }
    if !m.is_dir() {
        return Err(refused(dir, "is not a directory".into()));
    }
    if m.uid() != euid() {
        return Err(refused(
            dir,
            format!(
                "is owned by user {}, not by admin's user {}",
                m.uid(),
                euid()
            ),
        ));
    }
    Ok(m)
}

/// The store at `path` is admin's regular file, in a directory where nobody else can remove
/// or replace it (see the module doc).
///
/// # Errors
/// `Io` (permission denied) naming what is wrong; `Tampered` when the store is not a regular
/// file.
pub(crate) fn check_store_place(path: &Path) -> Result<(), StoreError> {
    let dir = parent(path);
    let mode = dir_meta(path)?.mode();
    if mode & STICKY == 0 && mode & OTHERS_WRITE != 0 {
        return Err(refused(
            dir,
            format!(
                "has mode {:o}: a directory others can write must have the sticky bit",
                mode & 0o7777
            ),
        ));
    }
    let m = fs::symlink_metadata(path).map_err(|e| StoreError::io(path, e))?;
    if !m.file_type().is_file() {
        return Err(StoreError::Tampered(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if m.uid() != euid() {
        return Err(refused(
            path,
            format!(
                "is owned by user {}, not by admin's user {}; a store must have the data directory's owner (chown {} {})",
                m.uid(),
                euid(),
                euid(),
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Nobody but admin can add a file to the directory holding `path`.
///
/// # Errors
/// `Io` (permission denied) naming what is wrong.
pub(crate) fn check_private_parent(path: &Path) -> Result<(), StoreError> {
    let dir = parent(path);
    let mode = dir_meta(path)?.mode();
    if mode & OTHERS_WRITE != 0 {
        return Err(refused(
            dir,
            format!(
                "has mode {:o}: a store is built only where nobody else can add files",
                mode & 0o7777
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = fs::canonicalize(d.path()).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        (d, p)
    }

    #[test]
    fn a_store_in_a_shared_directory_without_the_sticky_bit_is_refused() {
        let (_d, p) = dir(0o770);
        fs::write(p.join("s.sqlite"), b"").unwrap();
        let e = check_store_place(&p.join("s.sqlite")).unwrap_err();
        assert!(e.to_string().contains("sticky"), "{e}");
    }

    #[test]
    fn a_store_in_a_sticky_shared_directory_is_accepted() {
        let (_d, p) = dir(0o1770);
        fs::write(p.join("s.sqlite"), b"").unwrap();
        check_store_place(&p.join("s.sqlite")).unwrap();
    }

    #[test]
    fn a_store_that_is_not_a_regular_file_is_refused() {
        let (_d, p) = dir(0o700);
        std::os::unix::fs::symlink(p.join("elsewhere"), p.join("s.sqlite")).unwrap();
        let e = check_store_place(&p.join("s.sqlite")).unwrap_err();
        assert!(matches!(e, StoreError::Tampered(_)), "{e}");
    }

    #[test]
    fn a_build_directory_others_can_write_is_refused() {
        let (_d, p) = dir(0o1770);
        assert!(check_private_parent(&p.join("s.sqlite")).is_err());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o750)).unwrap();
        check_private_parent(&p.join("s.sqlite")).unwrap();
    }
}

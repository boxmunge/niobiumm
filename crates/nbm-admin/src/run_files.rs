//! Reads and writes of admin's start-up files in its run directory (`run/niobiumm/admin`:
//! `starting`, `set-aside`, `ends` and their `.new` files).
//!
//! The directory is taken only when it is a real directory owned by admin's user and not
//! writable by group or others (the deployment makes it 64103:64103 0700). A file is taken
//! only when it is a regular file owned by admin's user with one link; no symbolic link is
//! followed. A `.new` file is removed first and created afresh (exclusive, mode 0600). Anything
//! else is refused with an error naming it, which callers treat as a file that can't be read
//! or written: the start-up work runs on, charging no realm.
use crate::server::io_fail;
use nbm_types::{ErrorCode, NbmError};
use rustix::fs::{self as rfs, Mode, OFlags};
use rustix::io::Errno;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

/// The largest start-up file admin reads (a set-aside or ends file for many realms).
const MAX_LEN: u64 = 1 << 20;

const OWNER_RW: Mode = Mode::RUSR.union(Mode::WUSR);

fn refused(path: &Path, why: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{} {why}, so admin does not use it", path.display()),
        "Remove it; admin's run directory and the files in it belong to admin's user (64103 in the deployment), with the directory 0700.",
    )
}

/// Checks the directory holding `path`.
fn check_dir(path: &Path) -> Result<(), NbmError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let m = dir
        .symlink_metadata()
        .map_err(|e| io_fail("cannot stat", dir, &e))?;
    let me = rustix::process::geteuid().as_raw();
    if !m.file_type().is_dir() {
        return Err(refused(dir, "is not a real directory"));
    }
    if std::os::unix::fs::MetadataExt::uid(&m) != me {
        return Err(refused(dir, &format!("is not owned by admin's user {me}")));
    }
    if std::os::unix::fs::MetadataExt::mode(&m) & 0o022 != 0 {
        return Err(refused(dir, "is writable by group or others"));
    }
    Ok(())
}

/// Checks an open file: regular, admin's, one link.
fn check_file(path: &Path, fd: &OwnedFd) -> Result<(), NbmError> {
    let st = rfs::fstat(fd).map_err(|e| io_fail("cannot stat", path, &e.into()))?;
    let me = rustix::process::geteuid().as_raw();
    if rfs::FileType::from_raw_mode(st.st_mode) != rfs::FileType::RegularFile {
        return Err(refused(path, "is not a regular file"));
    }
    if st.st_uid != me {
        return Err(refused(path, &format!("is not owned by admin's user {me}")));
    }
    if st.st_nlink != 1 {
        return Err(refused(path, "has more than one link"));
    }
    Ok(())
}

fn open(path: &Path, flags: OFlags, mode: Mode) -> Result<Option<OwnedFd>, NbmError> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    match rfs::open(path, flags, mode) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP) => Err(refused(path, "is a symbolic link")),
        Err(e) => Err(io_fail("cannot open", path, &e.into())),
    }
}

/// The text of `path`; `None` when there is no such file.
///
/// # Errors
/// When the directory or the file is refused (see the module), or can't be read.
pub(crate) fn read(path: &Path) -> Result<Option<String>, NbmError> {
    check_dir(path)?;
    let Some(fd) = open(path, OFlags::RDONLY, Mode::empty())? else {
        return Ok(None);
    };
    check_file(path, &fd)?;
    let mut text = String::new();
    std::fs::File::from(fd)
        .take(MAX_LEN)
        .read_to_string(&mut text)
        .map_err(|e| io_fail("cannot read", path, &e))?;
    Ok(Some(text))
}

/// Replaces `path` with `text`: written to `<path>.new` (removed first, then created
/// exclusively) and renamed over `path`, so an end mid-write leaves a whole file.
///
/// # Errors
/// When the directory is refused, or the file can't be written or renamed.
pub(crate) fn replace(path: &Path, text: &str) -> Result<(), NbmError> {
    check_dir(path)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = std::path::PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(io_fail("cannot remove", &tmp, &e))
        }
        _ => {}
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
    let fd = open(&tmp, flags, OWNER_RW)?.ok_or_else(|| refused(&tmp, "vanished"))?;
    std::fs::File::from(fd)
        .write_all(text.as_bytes())
        .map_err(|e| io_fail("cannot write", &tmp, &e))?;
    std::fs::rename(&tmp, path).map_err(|e| io_fail("cannot rename", path, &e))
}

/// Empties `path` in place (creating it if need be), which needs no free space.
///
/// # Errors
/// When the directory or the file is refused, or it can't be emptied.
pub(crate) fn truncate(path: &Path) -> Result<(), NbmError> {
    check_dir(path)?;
    let fd = open(path, OFlags::WRONLY | OFlags::CREATE, OWNER_RW)?
        .ok_or_else(|| refused(path, "vanished"))?;
    check_file(path, &fd)?;
    rfs::ftruncate(&fd, 0).map_err(|e| io_fail("cannot empty", path, &e.into()))
}

/// Removes `path`; one already gone is fine. Nothing is removed in a refused directory.
///
/// # Errors
/// When the directory is refused or the file can't be removed.
pub(crate) fn remove(path: &Path) -> Result<(), NbmError> {
    check_dir(path)?;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(io_fail("cannot remove", path, &e))
        }
        _ => Ok(()),
    }
}

/// The `admin_run_dir_refused` instance warning of `health`, while the run directory `dir`
/// is refused: no end of a start is counted then and no realm can be set aside.
/// None while the directory is missing (start-up makes it).
pub(crate) fn warning(dir: &Path) -> Option<serde_json::Value> {
    if dir
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return None;
    }
    let why = check_dir(&dir.join("starting")).err()?;
    Some(serde_json::json!({
        "code": "admin_run_dir_refused",
        "message": format!(
            "admin does not use its run directory ({}), so the ends of its starts are not counted and no realm is set aside: a realm whose start-up work ends admin is run again at every start. {}",
            nbm_types::logtext::one_line(&why.message, 300),
            why.fix
        ),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(tag: &str) -> tempfile::TempDir {
        let d = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn a_planted_link_is_refused_and_never_written_through() {
        let d = dir("nbm-runfiles-link");
        let target = d.path().join("elsewhere");
        std::fs::write(&target, b"keep").unwrap();
        let note = d.path().join("starting");
        std::os::unix::fs::symlink(&target, &note).unwrap();
        std::os::unix::fs::symlink(&target, d.path().join("starting.new")).unwrap();
        assert!(read(&note).is_err());
        assert!(truncate(&note).is_err());
        replace(&note, "doing x\n").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(read(&note).unwrap().as_deref(), Some("doing x\n"));
    }

    #[test]
    fn a_directory_others_can_write_is_refused() {
        let d = dir("nbm-runfiles-mode");
        let note = d.path().join("starting");
        std::fs::write(&note, b"").unwrap();
        assert!(warning(d.path()).is_none());
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read(&note).is_err());
        assert!(replace(&note, "x").is_err());
        assert!(remove(&note).is_err());
        let w = warning(d.path()).unwrap();
        assert_eq!(w["code"], "admin_run_dir_refused");
        assert!(w["message"]
            .as_str()
            .unwrap()
            .contains("writable by group or others"));
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read(&note).unwrap().as_deref(), Some(""));
    }

    #[test]
    fn a_directory_or_hard_link_is_refused() {
        let d = dir("nbm-runfiles-kind");
        let sub = d.path().join("set-aside");
        std::fs::create_dir(&sub).unwrap();
        assert!(read(&sub).is_err());
        assert!(truncate(&sub).is_err());
        let one = d.path().join("one");
        std::fs::write(&one, b"x").unwrap();
        std::fs::hard_link(&one, d.path().join("ends")).unwrap();
        assert!(read(&d.path().join("ends")).is_err());
        assert!(truncate(&d.path().join("ends")).is_err());
        assert_eq!(std::fs::read(&one).unwrap(), b"x");
    }
}

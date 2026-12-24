//! The directories admin shares with `front` (`data/outbox-pending/`, `data/realms/`).
//! `front` may create, rename and remove entries in them, and in `data/` itself, so admin
//! never acts on them by path alone. It opens the directory without following a symbolic
//! link, checks that the handle is a directory admin owns, and then lists and removes
//! entries relative to that handle, never following an entry. Listings are bounded.
use crate::paths::Paths;
use nbm_types::RealmId;
use rustix::fs::{self as rfs, AtFlags, Dir, Mode, OFlags};
use rustix::io::Errno;
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

/// The most entries one recursive removal visits, so a deep or wide tree can't hold admin.
const REMOVE_BUDGET: usize = 1024;
const STICKY: rfs::RawMode = 0o1000;

/// A checked handle on a shared directory.
pub struct SharedDir {
    fd: OwnedFd,
    path: PathBuf,
}

/// Some entry names of a directory, at most the number asked for.
pub struct Listing {
    pub names: Vec<CString>,
    /// More entries are there than were listed.
    pub more: bool,
}

fn flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn problem(path: &Path, what: &str) -> io::Error {
    io::Error::other(format!("{} {what}", path.display()))
}

impl SharedDir {
    /// Opens `path`, or `None` if nothing is there.
    ///
    /// # Errors
    /// When `path` is a symbolic link or not a directory, is not owned by admin's user, or
    /// can't be opened.
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        let fd = match rfs::open(path, flags(), Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(problem(
                    path,
                    "is not a directory (a symbolic link or a file)",
                ))
            }
            Err(e) => return Err(io::Error::from(e)),
        };
        let st = rfs::fstat(&fd)?;
        if rfs::FileType::from_raw_mode(st.st_mode) != rfs::FileType::Directory {
            return Err(problem(path, "is not a directory"));
        }
        let me = rustix::process::geteuid().as_raw();
        if st.st_uid != me {
            return Err(problem(
                path,
                &format!("is owned by user {}, not by admin's user {me}", st.st_uid),
            ));
        }
        Ok(Some(Self {
            fd,
            path: path.to_path_buf(),
        }))
    }

    /// Creates the directory `path` if nothing is there (its parent must exist), then opens
    /// it as [`SharedDir::open`] does. A symbolic link or another user's directory put in
    /// its place is refused, never followed.
    ///
    /// # Errors
    /// As [`SharedDir::open`], or when the directory can't be created.
    pub fn create(path: &Path) -> io::Result<Self> {
        match rfs::mkdir(path, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(io::Error::from(e)),
        }
        Self::open(path)?.ok_or_else(|| problem(path, "was removed as it was created"))
    }

    /// Adds the sticky bit to the directory's mode, if it lacks it: then nobody else can
    /// remove or rename a file of admin's in it.
    ///
    /// # Errors
    /// When the mode can't be read or set.
    pub fn ensure_sticky(&self) -> io::Result<()> {
        let mode = rfs::fstat(&self.fd)?.st_mode & 0o7777;
        if mode & STICKY == 0 {
            rfs::fchmod(&self.fd, Mode::from_raw_mode(mode | STICKY))?;
        }
        Ok(())
    }

    /// Makes a new directory in this one that only admin can enter, under a name nobody can
    /// know in advance (`tag` then 16 hex digits), and returns its name and a checked handle
    /// on it.
    ///
    /// # Errors
    /// When no random name can be drawn, or the directory can't be made or isn't admin's
    /// private directory once made.
    pub fn private_dir(&self, tag: &str) -> io::Result<(CString, SharedDir)> {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
        let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let name = CString::new(format!("{tag}{hex}")).map_err(io::Error::other)?;
        rfs::mkdirat(&self.fd, &name, Mode::from_raw_mode(0o700))?;
        let path = self.path.join(name.to_string_lossy().as_ref());
        let fd = rfs::openat(&self.fd, &name, flags(), Mode::empty())?;
        let st = rfs::fstat(&fd)?;
        let me = rustix::process::geteuid().as_raw();
        if rfs::FileType::from_raw_mode(st.st_mode) != rfs::FileType::Directory
            || st.st_uid != me
            || st.st_mode & 0o077 != 0
        {
            return Err(problem(&path, "is not the private directory admin made"));
        }
        Ok((name, Self { fd, path }))
    }

    /// Sets the directory's group through the handle.
    ///
    /// # Errors
    /// When the group can't be set.
    pub fn set_group(&self, gid: u32) -> io::Result<()> {
        Ok(rfs::fchown(&self.fd, None, Some(rfs::Gid::from_raw(gid)))?)
    }

    /// Sets the directory's mode through the handle.
    ///
    /// # Errors
    /// When the mode can't be set.
    pub fn set_mode(&self, mode: rfs::RawMode) -> io::Result<()> {
        Ok(rfs::fchmod(&self.fd, Mode::from_raw_mode(mode))?)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Up to `max` entry names (without `.` and `..`), in directory order.
    ///
    /// # Errors
    /// When the directory can't be read.
    pub fn list(&self, max: usize) -> io::Result<Listing> {
        list(self.fd.as_fd(), max)
    }

    /// Creates the regular file `name`, which must not exist, at `mode`, open for reading
    /// and writing.
    ///
    /// # Errors
    /// When it exists or can't be created.
    pub fn create_file(&self, name: &CStr, mode: rfs::RawMode) -> io::Result<std::fs::File> {
        let fd = rfs::openat(
            &self.fd,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )?;
        Ok(std::fs::File::from(fd))
    }

    /// Opens the regular file `name` for reading and writing, creating it at `mode` when it
    /// isn't there; never follows it. Returns the file and whether this call created it.
    ///
    /// # Errors
    /// When it is a symbolic link or not a regular file, or can't be opened or created.
    pub fn open_or_create_file(
        &self,
        name: &CStr,
        mode: rfs::RawMode,
    ) -> io::Result<(std::fs::File, bool)> {
        let base = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let (fd, created) = match rfs::openat(&self.fd, name, base, Mode::empty()) {
            Ok(fd) => (fd, false),
            Err(Errno::NOENT) => {
                let fd = rfs::openat(
                    &self.fd,
                    name,
                    base | OFlags::CREATE | OFlags::EXCL,
                    Mode::from_raw_mode(mode),
                )?;
                rfs::fchmod(&fd, Mode::from_raw_mode(mode))?;
                (fd, true)
            }
            Err(e) => return Err(io::Error::from(e)),
        };
        if rfs::FileType::from_raw_mode(rfs::fstat(&fd)?.st_mode) != rfs::FileType::RegularFile {
            return Err(problem(
                &self.path.join(name.to_string_lossy().as_ref()),
                "is not a regular file",
            ));
        }
        Ok((std::fs::File::from(fd), created))
    }

    /// Opens the entry `name` for reading without following it or blocking on it; `None`
    /// when it isn't there.
    ///
    /// # Errors
    /// When it is a symbolic link or can't be opened.
    pub fn open_entry(&self, name: &CStr) -> io::Result<Option<std::fs::File>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        match rfs::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => Ok(Some(std::fs::File::from(fd))),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(io::Error::from(e)),
        }
    }

    /// Renames the entry `name` to `to_name` in `to`, replacing what is there, and fsyncs
    /// both directories.
    ///
    /// # Errors
    /// When the rename or a sync fails.
    pub fn rename_to(&self, name: &CStr, to: &SharedDir, to_name: &CStr) -> io::Result<()> {
        rfs::renameat(&self.fd, name, &to.fd, to_name)?;
        rfs::fsync(&to.fd)?;
        rfs::fsync(&self.fd)?;
        Ok(())
    }

    /// The directory's group.
    ///
    /// # Errors
    /// When it can't be read.
    pub fn gid(&self) -> io::Result<u32> {
        Ok(rfs::fstat(&self.fd)?.st_gid)
    }

    /// The identity of the entry `name` (never followed), read with `fstatat`: nothing is
    /// opened, so no descriptor of it is closed (closing one drops this process's locks on
    /// the file). `None` when it isn't there.
    ///
    /// # Errors
    /// When it can't be looked up.
    pub fn entry_id(&self, name: &CStr) -> io::Result<Option<nbm_types::fsutil::FileId>> {
        let st = match rfs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(io::Error::from(e)),
        };
        nbm_store::to_wal::file_id(&st).map(Some)
    }

    /// Whether an entry `name` is there, whatever it is (never followed).
    ///
    /// # Errors
    /// When it can't be looked up.
    pub fn contains(&self, name: &CStr) -> io::Result<bool> {
        match rfs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(io::Error::from(e)),
        }
    }

    /// Removes the entry `name` whatever it is, never following it: a directory is
    /// removed with what it holds, up to a fixed number of entries. A missing entry is not
    /// an error.
    ///
    /// # Errors
    /// When the entry, or a tree too large to remove in one go, can't be removed.
    pub fn remove(&self, name: &CStr) -> io::Result<()> {
        let mut budget = REMOVE_BUDGET;
        match remove(self.fd.as_fd(), name, &mut budget) {
            Err(Errno::NOENT) => Ok(()),
            r => r.map_err(io::Error::from),
        }
    }
}

/// Removes a realm's store and its `-wal` and `-shm`, whatever each one is, through a
/// checked handle on the store directory. Every name is tried.
///
/// The `-journal` placeholder stays while admin runs: a read of the realm that started before
/// the removal may still be on its way to SQLite's first read, which looks for a journal at
/// that name, and only admin's placeholder there keeps any other file from being taken for
/// one. [`remove_left_placeholders`] removes it at the next start.
///
/// # Errors
/// The first name that could not be removed (or the directory, if it was refused).
pub fn remove_store_files(paths: &Paths, id: &RealmId) -> Result<(), (PathBuf, io::Error)> {
    let dir = paths.stores_dir();
    let Some(d) = SharedDir::open(&dir).map_err(|e| (dir.clone(), e))? else {
        return Ok(());
    };
    let mut first = None;
    for suffix in ["", "-wal", "-shm"] {
        let name = format!("{id}.sqlite{suffix}");
        let removed = CString::new(name.as_str())
            .map_err(io::Error::other)
            .and_then(|c| d.remove(&c));
        if let Err(e) = removed {
            first.get_or_insert((dir.join(name), e));
        }
    }
    first.map_or(Ok(()), Err)
}

/// The most store-directory entries one start-up pass over placeholders looks at.
const PLACEHOLDER_SCAN_MAX: usize = 4096;

/// At start-up, before any store is read, removes each `<id>.sqlite-journal` whose `<id>` is
/// not a live realm and has no store beside it (the placeholder of a removed realm, which
/// [`remove_store_files`] leaves). Returns how many it removed. An entry that can't be looked
/// at or removed is logged and left; a leftover placeholder is an empty file nothing reads.
pub fn remove_left_placeholders(paths: &Paths, live: &BTreeSet<String>) -> usize {
    let dir = paths.stores_dir();
    let listing = match SharedDir::open(&dir).and_then(|d| {
        d.map(|d| d.list(PLACEHOLDER_SCAN_MAX).map(|l| (d, l)))
            .transpose()
    }) {
        Ok(Some(found)) => found,
        Ok(None) => return 0,
        Err(e) => {
            eprintln!(
                "admin: cannot look for left placeholders in {}: {e}",
                dir.display()
            );
            return 0;
        }
    };
    let (d, listing) = listing;
    let mut removed: usize = 0;
    for name in &listing.names {
        let Some(stem) = name.to_bytes().strip_suffix(b".sqlite-journal") else {
            continue;
        };
        let Ok(stem) = std::str::from_utf8(stem) else {
            continue;
        };
        if live.contains(stem) {
            continue;
        }
        let gone = CString::new(format!("{stem}.sqlite"))
            .map_err(io::Error::other)
            .and_then(|store| d.contains(&store))
            .and_then(|has_store| {
                if has_store {
                    Ok(false)
                } else {
                    d.remove(name).map(|()| true)
                }
            });
        match gone {
            Ok(true) => removed = removed.saturating_add(1),
            Ok(false) => {}
            Err(e) => eprintln!(
                "admin: cannot remove {}/{}; it is left as it is: {e}",
                dir.display(),
                nbm_types::logtext::bytes_one_line(name.to_bytes(), 80)
            ),
        }
    }
    removed
}

fn list(fd: BorrowedFd<'_>, max: usize) -> io::Result<Listing> {
    let mut dir = Dir::read_from(fd)?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        if names.len() >= max {
            return Ok(Listing { names, more: true });
        }
        names.push(name.to_owned());
    }
    Ok(Listing { names, more: false })
}

fn remove(dir: BorrowedFd<'_>, name: &CStr, budget: &mut usize) -> rustix::io::Result<()> {
    *budget = budget.checked_sub(1).ok_or(Errno::NOSPC)?;
    match rfs::unlinkat(dir, name, AtFlags::empty()) {
        // Linux says EISDIR for a directory, macOS EPERM.
        Err(e @ (Errno::ISDIR | Errno::PERM)) => {
            let sub = match rfs::openat(dir, name, flags(), Mode::empty()) {
                Ok(sub) => sub,
                // An empty directory is removed without being opened.
                Err(_) => return rfs::unlinkat(dir, name, AtFlags::REMOVEDIR).map_err(|_| e),
            };
            remove_children(sub.as_fd(), budget)?;
            rfs::unlinkat(dir, name, AtFlags::REMOVEDIR)
        }
        r => r,
    }
}

fn remove_children(dir: BorrowedFd<'_>, budget: &mut usize) -> rustix::io::Result<()> {
    loop {
        let listing = list(dir, 64).map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
        for name in &listing.names {
            match remove(dir, name, budget) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(e),
            }
        }
        if !listing.more {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn tmp() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        (d, p)
    }

    #[test]
    fn a_missing_directory_is_none() {
        let (_d, p) = tmp();
        assert!(SharedDir::open(&p.join("absent")).unwrap().is_none());
    }

    #[test]
    fn a_symlinked_directory_is_refused() {
        let (_d, p) = tmp();
        std::fs::create_dir(p.join("real")).unwrap();
        std::os::unix::fs::symlink(p.join("real"), p.join("link")).unwrap();
        let e = SharedDir::open(&p.join("link")).err().unwrap();
        assert!(e.to_string().contains("not a directory"), "{e}");
    }

    #[test]
    fn a_file_is_refused() {
        let (_d, p) = tmp();
        std::fs::write(p.join("f"), b"").unwrap();
        assert!(SharedDir::open(&p.join("f")).is_err());
    }

    #[test]
    fn listing_is_bounded() {
        let (_d, p) = tmp();
        for i in 0..5 {
            std::fs::write(p.join(format!("n{i}")), b"").unwrap();
        }
        let d = SharedDir::open(&p).unwrap().unwrap();
        let l = d.list(3).unwrap();
        assert!(l.names.len() == 3 && l.more);
        let l = d.list(5).unwrap();
        assert!(l.names.len() == 5 && !l.more);
    }

    #[test]
    fn remove_never_follows_a_symlink() {
        let (_d, p) = tmp();
        std::fs::create_dir(p.join("shared")).unwrap();
        std::fs::create_dir(p.join("elsewhere")).unwrap();
        std::fs::write(p.join("elsewhere/kept"), b"x").unwrap();
        std::os::unix::fs::symlink(p.join("elsewhere"), p.join("shared/link")).unwrap();
        let d = SharedDir::open(&p.join("shared")).unwrap().unwrap();
        d.remove(c"link").unwrap();
        assert!(p.join("elsewhere/kept").exists());
        assert!(std::fs::symlink_metadata(p.join("shared/link")).is_err());
    }

    #[test]
    fn remove_takes_a_directory_with_what_it_holds() {
        let (_d, p) = tmp();
        std::fs::create_dir_all(p.join("shared/sub/deeper")).unwrap();
        std::fs::write(p.join("shared/sub/deeper/f"), b"x").unwrap();
        std::fs::create_dir(p.join("elsewhere")).unwrap();
        std::fs::write(p.join("elsewhere/kept"), b"x").unwrap();
        std::os::unix::fs::symlink(p.join("elsewhere"), p.join("shared/sub/link")).unwrap();
        let d = SharedDir::open(&p.join("shared")).unwrap().unwrap();
        d.remove(c"sub").unwrap();
        d.remove(c"absent").unwrap();
        assert!(!p.join("shared/sub").exists());
        assert!(p.join("elsewhere/kept").exists());
    }

    #[test]
    fn an_empty_directory_admin_cannot_open_is_still_removed() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, p) = tmp();
        std::fs::create_dir_all(p.join("shared/locked")).unwrap();
        std::fs::set_permissions(
            p.join("shared/locked"),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let d = SharedDir::open(&p.join("shared")).unwrap().unwrap();
        d.remove(c"locked").unwrap();
        assert!(std::fs::symlink_metadata(p.join("shared/locked")).is_err());
    }

    #[test]
    fn a_private_dir_is_admins_and_closed_to_others() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (_d, p) = tmp();
        std::fs::create_dir(p.join("shared")).unwrap();
        std::fs::set_permissions(p.join("shared"), std::fs::Permissions::from_mode(0o2770))
            .unwrap();
        let d = SharedDir::open(&p.join("shared")).unwrap().unwrap();
        d.ensure_sticky().unwrap();
        let m = std::fs::metadata(p.join("shared")).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o3770);
        let (name, w) = d.private_dir(".work.").unwrap();
        let m = std::fs::metadata(w.path()).unwrap();
        assert_eq!(m.mode() & 0o077, 0);
        assert!(name.to_str().unwrap().starts_with(".work."));
        assert_ne!(d.private_dir(".work.").unwrap().0, name);
    }

    #[test]
    fn a_tree_over_the_budget_is_an_error() {
        let (_d, p) = tmp();
        std::fs::create_dir_all(p.join("shared/big")).unwrap();
        for i in 0..=REMOVE_BUDGET {
            std::fs::write(p.join(format!("shared/big/{i}")), b"").unwrap();
        }
        let d = SharedDir::open(&p.join("shared")).unwrap().unwrap();
        assert!(d.remove(c"big").is_err());
    }
}

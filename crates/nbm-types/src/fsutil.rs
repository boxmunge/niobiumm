//! Crash-safe file writes.
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// How many leftover temp names [`atomic_write`] skips before it gives up.
const TEMP_TRIES: u32 = 16;

/// A file's identity and every attribute a write changes, to tell whether it is still the file seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    /// A write can set mtime back, never ctime.
    ctime: (i64, i64),
}

impl FileId {
    #[must_use]
    pub fn of(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }

    /// From the fields of a `stat` taken without opening the file.
    #[must_use]
    pub fn from_parts(
        (dev, ino): (u64, u64),
        len: u64,
        mtime: (i64, i64),
        ctime: (i64, i64),
    ) -> Self {
        Self {
            dev,
            ino,
            len,
            mtime,
            ctime,
        }
    }

    /// The file's length in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.len
    }

    /// The file's device and inode.
    #[must_use]
    pub fn dev_ino(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

/// Flushes a directory's entries to disk.
///
/// # Errors
/// Any I/O error opening or syncing the directory.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Writes `bytes` to `path` atomically with permissions exactly `mode`:
/// temp file in the same directory, fsync, rename, then fsync the directory.
///
/// # Errors
/// Any I/O error; the temp file is removed on failure.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    // A temp file a killed process left under the same name (a container's process id
    // repeats) is skipped, never reused: the next sequence number is tried.
    let (tmp, mut f) = 'found: {
        for _ in 0..TEMP_TRIES {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let mut tmp_name = std::ffi::OsString::from(".");
            tmp_name.push(name);
            tmp_name.push(format!(".tmp.{}.{seq}", std::process::id()));
            let tmp = dir.join(tmp_name);
            let opened = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&tmp);
            match opened {
                Ok(f) => break 'found (tmp, f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{TEMP_TRIES} temp names beside {} are already taken",
                path.display()
            ),
        ));
    };

    let result = (|| {
        f.set_permissions(Permissions::from_mode(mode))?; // exact mode, whatever the umask
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nbm-types-{tag}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn writes_replaces_and_sets_mode() {
        let d = tmpdir("aw");
        let p = d.join("f");
        atomic_write(&p, b"one", 0o600).unwrap();
        atomic_write(&p, b"two", 0o640).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1, "no temp file left");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_leftover_temp_name_is_skipped() {
        let d = tmpdir("awleft");
        let p = d.join("f");
        let next = SEQ.load(Ordering::Relaxed);
        for seq in next..next.saturating_add(4) {
            fs::write(
                d.join(format!(".f.tmp.{}.{seq}", std::process::id())),
                b"old",
            )
            .unwrap();
        }
        atomic_write(&p, b"new", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"new");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn failure_leaves_no_temp_and_reports() {
        let d = tmpdir("awfail");
        let p = d.join("missing-dir").join("f");
        assert!(atomic_write(&p, b"x", 0o600).is_err());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(&d).unwrap();
    }
}

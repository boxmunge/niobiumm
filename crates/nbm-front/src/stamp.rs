//! Identity of a file on disk, used to notice that a watched file was replaced or edited.
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Device, inode, modification and change times, and length. A rename-over changes `ino` even when the
/// mtime is preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
    pub len: u64,
}

/// Stamps `path` without following a symlink.
///
/// # Errors
/// Any I/O error other than not-found; a symlink is `InvalidData`.
pub fn stamp(path: &Path) -> io::Result<Option<FileStamp>> {
    let md = match std::fs::symlink_metadata(path) {
        Ok(md) => md,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if md.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is a symlink", path.display()),
        ));
    }
    Ok(Some(FileStamp {
        dev: md.dev(),
        ino: md.ino(),
        mtime_ns: i128::from(md.mtime())
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(md.mtime_nsec())),
        ctime_ns: i128::from(md.ctime())
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(md.ctime_nsec())),
        len: md.len(),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs::{self, File};

    #[test]
    fn stamp_changes_on_rename_with_same_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, "one").unwrap();
        let before = stamp(&a).unwrap().unwrap();
        let mtime = fs::metadata(&a).unwrap().modified().unwrap();
        fs::write(&b, "two").unwrap();
        File::options()
            .write(true)
            .open(&b)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        fs::rename(&b, &a).unwrap();
        let after = stamp(&a).unwrap().unwrap();
        assert_eq!(before.mtime_ns, after.mtime_ns);
        assert_ne!(before.ino, after.ino);
        assert_ne!(before, after);
    }

    #[test]
    fn unchanged_file_stamps_equal() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        fs::write(&a, "one").unwrap();
        assert_eq!(stamp(&a).unwrap(), stamp(&a).unwrap());
    }

    #[test]
    fn same_length_in_place_edit_changes_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        fs::write(&a, "one").unwrap();
        let before = stamp(&a).unwrap().unwrap();
        let mtime = fs::metadata(&a).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let f = File::options().write(true).open(&a).unwrap();
        std::io::Write::write_all(&mut &f, b"two").unwrap();
        f.set_modified(mtime).unwrap();
        let after = stamp(&a).unwrap().unwrap();
        assert_eq!(
            (before.ino, before.len, before.mtime_ns),
            (after.ino, after.len, after.mtime_ns)
        );
        assert_ne!(before, after);
    }

    #[test]
    fn stamp_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(stamp(&dir.path().join("nope")).unwrap(), None);
    }

    #[test]
    fn stamp_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path().join("t");
        fs::write(&t, "x").unwrap();
        let l = dir.path().join("l");
        std::os::unix::fs::symlink(&t, &l).unwrap();
        assert_eq!(stamp(&l).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}

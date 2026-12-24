//! Publishing an export file without ever overwriting one: write to a
//! `.partial-` name, fsync, then `hard_link` it to its final name, which fails if the name
//! exists. A crash leaves only `.partial-` files, which start-up removes.
use nbm_types::{ErrorCode, NbmError};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The mode of every export file (group-readable by the control plane's collector).
pub(crate) const EXPORT_MODE: u32 = 0o640;

const PARTIAL: &str = ".partial-";

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A file being written: `tmp` is where the bytes go, `name` is what it is published as.
#[derive(Debug, Clone)]
pub(crate) struct Staged {
    pub tmp: PathBuf,
    pub name: String,
    final_path: PathBuf,
}

/// `<dir>/<name>.partial-<pid>-<n>`; nothing is created.
pub(crate) fn stage(dir: &Path, name: &str) -> Staged {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    Staged {
        tmp: dir.join(format!("{name}{PARTIAL}{}-{n}", std::process::id())),
        name: name.to_owned(),
        final_path: dir.join(name),
    }
}

fn io_err(what: &str, path: &Path, e: &std::io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{what} {}: {e}", path.display()),
        "Check the export directory is mounted and writable by admin.",
    )
}

/// Sets [`EXPORT_MODE`], links the staged file to its final name, removes the temp name and
/// syncs the directory. The temp file is removed on every outcome.
///
/// # Errors
/// `conflict` when the final name exists; `internal` naming the path on any other I/O error.
/// An `internal` error from the final directory sync comes after the link, so the file is
/// already published (its message says so); [`PublishFailure::linked`] tells the two apart.
pub(crate) fn publish(s: &Staged) -> Result<(), PublishFailure> {
    let before = |error| PublishFailure {
        error,
        linked: false,
    };
    if let Err(e) = std::fs::set_permissions(&s.tmp, std::fs::Permissions::from_mode(EXPORT_MODE)) {
        discard(s);
        return Err(before(io_err("cannot set the mode of", &s.tmp, &e)));
    }
    let linked = std::fs::hard_link(&s.tmp, &s.final_path);
    discard(s);
    match linked {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(before(name_taken(s)))
        }
        Err(e) => return Err(before(io_err("cannot publish", &s.final_path, &e))),
    }
    let dir = s.final_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| PublishFailure {
            error: io_err(
                &format!("{} was published, but cannot sync", s.name),
                dir,
                &e,
            ),
            linked: true,
        })
}

/// A failed [`publish`]; `linked` is true when the file is already at its final name.
#[derive(Debug)]
pub(crate) struct PublishFailure {
    pub error: NbmError,
    pub linked: bool,
}

impl From<PublishFailure> for NbmError {
    fn from(f: PublishFailure) -> Self {
        f.error
    }
}

fn name_taken(s: &Staged) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        None,
        format!("An export named {} already exists.", s.name),
        "Collect or remove it, or retry in a second; export names carry the second they were taken.",
    )
}

/// Refuses early, before any work, when the final name is taken. [`publish`]'s link stays
/// the real guard; this only saves an op from committing for a file it can't publish.
///
/// # Errors
/// `conflict` as [`publish`] gives; `internal` when the name can't be checked.
pub(crate) fn not_taken(s: &Staged) -> Result<(), NbmError> {
    match std::fs::symlink_metadata(&s.final_path) {
        Ok(_) => Err(name_taken(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err("cannot check", &s.final_path, &e)),
    }
}

/// Removes the temp file if present; a failure other than NotFound is logged.
pub(crate) fn discard(s: &Staged) {
    match std::fs::remove_file(&s.tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("admin: could not remove {}: {e}", s.tmp.display()),
    }
}

/// Streamed SHA-256 and size of a file; `None` when `go_on` answers `false` between two
/// reads, which stops it there.
///
/// # Errors
/// `internal` naming the path when it can't be read.
pub(crate) fn digest(
    path: &Path,
    go_on: &dyn Fn() -> bool,
) -> Result<Option<([u8; 32], u64)>, NbmError> {
    let mut f = std::fs::File::open(path).map_err(|e| io_err("cannot open", path, &e))?;
    let (mut h, mut size, mut buf) = (Sha256::new(), 0u64, vec![0u8; 64 * 1024]);
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err("cannot read", path, &e)),
        };
        let chunk = buf.get(..n).ok_or_else(|| {
            io_err(
                "cannot read",
                path,
                &std::io::Error::other("read overran its buffer"),
            )
        })?;
        h.update(chunk);
        if !go_on() {
            return Ok(None);
        }
        size = u64::try_from(n)
            .ok()
            .and_then(|n| size.checked_add(n))
            .ok_or_else(|| io_err("cannot size", path, &std::io::Error::other("size overflow")))?;
    }
    Ok(Some((h.finalize().into(), size)))
}

/// Whether `name` is `<name>.partial-<pid>-<n>`, the shape [`stage`] produces.
fn is_partial_name(name: &str) -> bool {
    let Some((stem, tail)) = name.rsplit_once(PARTIAL) else {
        return false;
    };
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    !stem.is_empty()
        && tail
            .split_once('-')
            .is_some_and(|(p, n)| digits(p) && digits(n))
}

/// Removes every regular file in `dir` named `<name>.partial-<pid>-<n>` (what [`stage`]
/// makes); returns how many. Published files, directories and other names are left alone.
///
/// # Errors
/// `internal` when the directory can't be listed (including missing) or a file removed.
pub(crate) fn sweep_partials(dir: &Path) -> Result<usize, NbmError> {
    let mut removed = 0usize;
    for entry in std::fs::read_dir(dir).map_err(|e| io_err("cannot list", dir, &e))? {
        let entry = entry.map_err(|e| io_err("cannot list", dir, &e))?;
        let p = entry.path();
        let is_file = entry
            .file_type()
            .map_err(|e| io_err("cannot inspect", &p, &e))?
            .is_file();
        if is_file && is_partial_name(&entry.file_name().to_string_lossy()) {
            std::fs::remove_file(&p).map_err(|e| io_err("cannot remove", &p, &e))?;
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_moves_tmp_to_name() {
        let d = tempfile::tempdir().unwrap();
        let s = stage(d.path(), "a.sqlite");
        std::fs::write(&s.tmp, b"bytes").unwrap();
        publish(&s).unwrap();
        assert_eq!(std::fs::read(d.path().join("a.sqlite")).unwrap(), b"bytes");
        assert!(!s.tmp.exists());
    }

    #[test]
    fn publish_sets_the_export_mode() {
        let d = tempfile::tempdir().unwrap();
        let s = stage(d.path(), "a.sqlite");
        std::fs::write(&s.tmp, b"x").unwrap();
        std::fs::set_permissions(&s.tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        publish(&s).unwrap();
        let m = std::fs::metadata(d.path().join("a.sqlite")).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, EXPORT_MODE);
    }

    #[test]
    fn publish_never_overwrites() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.sqlite"), b"old").unwrap();
        let s = stage(d.path(), "a.sqlite");
        std::fs::write(&s.tmp, b"new").unwrap();
        let e = publish(&s).unwrap_err();
        assert!(!e.linked);
        assert_eq!(e.error.code, ErrorCode::Conflict);
        assert_eq!(std::fs::read(d.path().join("a.sqlite")).unwrap(), b"old");
        assert!(!s.tmp.exists());
    }

    #[test]
    fn sweep_removes_only_partials() {
        let d = tempfile::tempdir().unwrap();
        for n in [
            "a.sqlite",
            "a.sqlite.partial-1-0",
            "journal-x.jsonl.partial-9-3",
        ] {
            std::fs::write(d.path().join(n), b"x").unwrap();
        }
        assert_eq!(sweep_partials(d.path()).unwrap(), 2);
        assert!(d.path().join("a.sqlite").exists());
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
        // A directory with a partial-shaped name, and look-alike names, are left alone.
        std::fs::create_dir(d.path().join("x.partial-1-1")).unwrap();
        std::fs::write(d.path().join("x.partial-old"), b"x").unwrap();
        assert_eq!(sweep_partials(d.path()).unwrap(), 0);
        assert!(sweep_partials(&d.path().join("missing")).is_err());
    }

    #[test]
    fn digest_matches_sha256_and_size() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        let (h, n) = digest(&p, &|| true).unwrap().unwrap();
        assert_eq!(n, 3);
        assert_eq!(h, <[u8; 32]>::from(Sha256::digest(b"abc")));
        assert!(digest(&p, &|| false).unwrap().is_none());
    }
}

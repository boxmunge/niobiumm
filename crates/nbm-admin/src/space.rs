//! Free space where `admin` journals (spec §4.3 "Journal space"). While the journal or the
//! witness filesystem has less than [`FLOOR_BYTES`] free, `admin` keeps
//! `witness/journal-space-low`, and while it exists `front` refuses changes that grant access
//! in every realm. Nothing that removes access is refused for space.
//!
//! A reserve file of [`RESERVE_BYTES`] in the journal directory keeps room for admin's ops
//! when something else fills the filesystem. `admin` writes it on its poll once free space is
//! under [`ARM_BELOW_BYTES`] (a roomy filesystem needs none) while still above the floor with
//! room for it, and deletes it once free space is under its size, before an op's journal
//! commit or before recovery finishes an interrupted one: a plain flush of staged rows, or
//! the poll, never releases it. A plain flush stops, leaving the rows staged, while free space
//! is under [`FLUSH_STOP_BYTES`], so the room kept for ops (and a released reserve) is never
//! spent on staged rows; a key change's drain stops there too, and the key change waits.
//! Rows an op must journal ahead of its own lines stop under the reserve's size
//! ([`op_drain_may_go_on`]); the op is then refused and they stay staged. An op that removes
//! access releases the reserve first and drains down to [`REVOKE_MARGIN_BYTES`] instead.
use crate::paths::Paths;
use nbm_store::witness::{self, marker_exists, witness_space_low_path};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Free bytes under which changes that grant access are paused.
pub const FLOOR_BYTES: u64 = 1 << 30;

/// The size of the reserve file.
pub const RESERVE_BYTES: u64 = 64 << 20;

/// Free bytes under which a plain flush of staged rows stops: twice the reserve.
pub const FLUSH_STOP_BYTES: u64 = RESERVE_BYTES.saturating_mul(2);

/// Free bytes an op that removes access leaves when it journals the rows staged ahead of
/// it: room for its own intent and lines, so its drain never runs the filesystem full.
pub const REVOKE_MARGIN_BYTES: u64 = RESERVE_BYTES / 16;

/// Free bytes under which the reserve is written.
pub const ARM_BELOW_BYTES: u64 = 4 << 30;

/// The reserve file's name in the journal directory.
pub const RESERVE_NAME: &str = "space-reserve";

/// The floor and the reserve size; tests use small ones.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub floor: u64,
    pub reserve: u64,
    pub arm_below: u64,
    pub flush_stop: u64,
}

pub const LIMITS: Limits = Limits {
    floor: FLOOR_BYTES,
    reserve: RESERVE_BYTES,
    arm_below: ARM_BELOW_BYTES,
    flush_stop: FLUSH_STOP_BYTES,
};

/// Bytes an unprivileged writer may still use on the filesystem holding `dir`.
///
/// # Errors
/// Any I/O error opening `dir` or reading its filesystem's figures.
pub fn available(dir: &Path) -> io::Result<u64> {
    let s = rustix::fs::fstatvfs(File::open(dir)?)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

/// The smaller of the journal and witness filesystems' free bytes.
///
/// # Errors
/// As [`available`], for either directory.
pub fn free(paths: &Paths) -> io::Result<u64> {
    // Test hook: `NBM_TEST_JOURNAL_FREE_FILE` names a file holding the free bytes to report,
    // so a test can cross the floor and come back without filling a disk.
    #[cfg(feature = "test-hooks")]
    if let Some(file) = std::env::var_os("NBM_TEST_JOURNAL_FREE_FILE") {
        return std::fs::read_to_string(file)?
            .trim()
            .parse()
            .map_err(io::Error::other);
    }
    Ok(available(&paths.journal_dir())?.min(available(&paths.witness_dir())?))
}

#[must_use]
pub fn reserve_path(paths: &Paths) -> PathBuf {
    paths.journal_dir().join(RESERVE_NAME)
}

/// Where free space stands after [`settle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub free: u64,
    /// Under the floor: the marker exists.
    pub low: bool,
    pub reserve_held: bool,
}

/// What [`settle`] changed, for the log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Changed {
    pub marker: Option<bool>,
    pub reserve: Option<bool>,
}

/// Who is settling, which decides what may happen to the reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settle {
    /// The flusher's poll: may write the reserve, never releases it.
    Poll,
    /// A plain flush of staged rows: neither writes nor releases it.
    Flush,
    /// An op's journal commit, or recovery finishing an interrupted one: may release it,
    /// never writes it.
    Op,
}

/// Brings the marker and the reserve in line with `free`. A `free` that could not be measured
/// sets the marker (grants pause until it can be) and is returned as the error. `by` decides
/// whether the reserve may be written or released.
///
/// # Errors
/// The measuring error; any I/O error creating or removing the marker or the reserve.
pub fn settle(
    paths: &Paths,
    free: io::Result<u64>,
    limits: Limits,
    by: Settle,
) -> io::Result<(Standing, Changed)> {
    let marker = witness_space_low_path(&paths.witness_dir());
    let free = match free {
        Ok(f) => f,
        Err(e) => {
            witness::set_marker(&marker, true)?;
            return Err(e);
        }
    };
    let low = free < limits.floor;
    let mut changed = Changed {
        marker: witness::set_marker(&marker, low)?.then_some(low),
        reserve: None,
    };
    let reserve = reserve_path(paths);
    let mut held = marker_exists(&reserve)?;
    if held && by == Settle::Op && free < limits.reserve {
        std::fs::remove_file(&reserve)?;
        nbm_types::fsutil::sync_dir(&paths.journal_dir())?;
        (held, changed.reserve) = (false, Some(false));
    } else if !held
        && by == Settle::Poll
        && free < limits.arm_below
        && free >= limits.floor.saturating_add(limits.reserve)
    {
        write_reserve(&reserve, limits.reserve)?;
        (held, changed.reserve) = (true, Some(true));
    }
    Ok((
        Standing {
            free,
            low,
            reserve_held: held,
        },
        changed,
    ))
}

/// Writes `size` zero bytes to a temporary file, syncs it and renames it into place.
fn write_reserve(path: &Path, size: u64) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let written = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        let chunk = vec![0u8; 1 << 20];
        let mut left = size;
        while left > 0 {
            let n = left.min(1 << 20);
            let part = chunk
                .get(..usize::try_from(n).map_err(io::Error::other)?)
                .ok_or_else(|| io::Error::other("reserve chunk out of range"))?;
            f.write_all(part)?;
            left = left.saturating_sub(n);
        }
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        nbm_types::fsutil::sync_dir(path.parent().unwrap_or(Path::new(".")))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn log(r: &io::Result<(Standing, Changed)>, floor: u64) {
    match r {
        Ok((s, c)) => {
            match c.marker {
                Some(true) => eprintln!(
                    "admin: {} bytes free for the journal, under the {floor}-byte floor; front pauses changes that grant access in every realm",
                    s.free
                ),
                Some(false) => eprintln!(
                    "admin: {} bytes free for the journal; changes that grant access resume",
                    s.free
                ),
                None => {}
            }
            match c.reserve {
                Some(false) => eprintln!(
                    "admin: {} bytes free for the journal; the space reserve was released for changes that remove access",
                    s.free
                ),
                Some(true) => eprintln!("admin: the journal space reserve was written"),
                None => {}
            }
        }
        Err(e) => eprintln!(
            "admin: free space for the journal could not be checked: {e}; changes that grant access stay paused"
        ),
    }
}

/// The flusher's check, every poll: may write the reserve back.
pub(crate) fn poll(paths: &Paths) {
    let r = settle(paths, free(paths), LIMITS, Settle::Poll);
    log(&r, LIMITS.floor);
}

/// Whether at least `min` bytes are free (not when unmeasurable). Never touches the reserve.
fn room(paths: &Paths, min: u64) -> bool {
    let r = settle(paths, free(paths), LIMITS, Settle::Flush);
    log(&r, LIMITS.floor);
    r.as_ref().is_ok_and(|(s, _)| s.free >= min)
}

/// Before a plain flush, or a key change's drain: never touches the reserve. `false` when
/// the work must stop and leave its rows staged: free space under [`FLUSH_STOP_BYTES`], or
/// not measurable.
pub(crate) fn before_flush(paths: &Paths) -> bool {
    room(paths, LIMITS.flush_stop)
}

/// Whether rows staged ahead of an op's own lines may still be journaled: free space at or
/// above the reserve's size, so they never take the room the reserve keeps for the op itself
/// (whether its file is still there or was released). An op that `revokes` access may use
/// that room down to [`REVOKE_MARGIN_BYTES`]. Never touches the reserve.
pub(crate) fn op_drain_may_go_on(paths: &Paths, revokes: bool) -> bool {
    room(
        paths,
        if revokes {
            REVOKE_MARGIN_BYTES
        } else {
            LIMITS.reserve
        },
    )
}

/// Before an op's journal commit, or before recovery finishes an interrupted commit (whose
/// remaining bytes are bounded by that one commit): may release the reserve, never writes
/// it, and never stops the work.
pub(crate) fn before_commit(paths: &Paths) {
    let r = settle(paths, free(paths), LIMITS, Settle::Op);
    log(&r, LIMITS.floor);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SMALL: Limits = Limits {
        floor: 1000,
        reserve: 100,
        arm_below: 4000,
        flush_stop: 200,
    };

    fn root() -> (tempfile::TempDir, Paths) {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::new(d.path().to_path_buf());
        std::fs::create_dir_all(paths.journal_dir()).unwrap();
        std::fs::create_dir_all(paths.witness_dir()).unwrap();
        (d, paths)
    }

    fn marker(p: &Paths) -> bool {
        nbm_store::witness::space_low(&p.witness_dir()).unwrap()
    }

    #[test]
    fn free_space_is_measured() {
        let (_d, p) = root();
        assert!(free(&p).unwrap() > 0);
    }

    #[test]
    fn under_the_floor_the_marker_is_kept_and_removed_once_above() {
        let (_d, p) = root();
        let (s, c) = settle(&p, Ok(999), SMALL, Settle::Op).unwrap();
        assert!(s.low && marker(&p));
        assert_eq!(c.marker, Some(true));
        let (_, c) = settle(&p, Ok(500), SMALL, Settle::Op).unwrap();
        assert_eq!(c.marker, None);
        let (s, c) = settle(&p, Ok(1000), SMALL, Settle::Op).unwrap();
        assert!(!s.low && !marker(&p));
        assert_eq!(c.marker, Some(false));
    }

    #[test]
    fn space_that_cannot_be_measured_pauses_grants() {
        let (_d, p) = root();
        assert!(settle(&p, Err(io::Error::other("no")), SMALL, Settle::Poll).is_err());
        assert!(marker(&p));
        assert!(!reserve_path(&p).exists());
    }

    #[test]
    fn the_reserve_is_written_when_space_tightens_and_released_under_its_own_size() {
        let (_d, p) = root();
        // A roomy filesystem needs none.
        let (s, _) = settle(&p, Ok(5000), SMALL, Settle::Poll).unwrap();
        assert!(!s.reserve_held);
        // Room for the floor but not the reserve on top: not written.
        let (s, _) = settle(&p, Ok(1050), SMALL, Settle::Poll).unwrap();
        assert!(!s.reserve_held);
        // A commit never writes it.
        let (s, _) = settle(&p, Ok(3000), SMALL, Settle::Op).unwrap();
        assert!(!s.reserve_held);
        let (s, c) = settle(&p, Ok(3000), SMALL, Settle::Poll).unwrap();
        assert!(s.reserve_held);
        assert_eq!(c.reserve, Some(true));
        assert_eq!(std::fs::metadata(reserve_path(&p)).unwrap().len(), 100);
        // Under the floor it is kept until free space is under its own size, and then only
        // an op's commit releases it: the poll and a plain flush leave it for the ops.
        let (s, _) = settle(&p, Ok(200), SMALL, Settle::Op).unwrap();
        assert!(s.low && s.reserve_held);
        let (s, _) = settle(&p, Ok(99), SMALL, Settle::Poll).unwrap();
        assert!(s.reserve_held);
        let (s, _) = settle(&p, Ok(99), SMALL, Settle::Flush).unwrap();
        assert!(s.reserve_held && reserve_path(&p).exists());
        let (s, c) = settle(&p, Ok(99), SMALL, Settle::Op).unwrap();
        assert!(!s.reserve_held && !reserve_path(&p).exists());
        assert_eq!(c.reserve, Some(false));
        // Not written back while under the floor; kept once written, however roomy.
        let (s, _) = settle(&p, Ok(900), SMALL, Settle::Poll).unwrap();
        assert!(!s.reserve_held);
        settle(&p, Ok(3000), SMALL, Settle::Poll).unwrap();
        let (s, _) = settle(&p, Ok(9000), SMALL, Settle::Poll).unwrap();
        assert!(s.reserve_held);
    }
}

//! Whether a store's `-wal` is its own (`nbm_store::wal_guard`), remembered per store for this
//! process, and the one way admin opens a realm's store ([`open_checked`]). The answer depends
//! only on the main file carrying the witness generation. A store found to own its `-wal` is
//! not read again while its file's device, inode and change time and the witness generation
//! are unchanged: the main-file read then runs at start-up, after a restore or any change to
//! the file, and for a realm whose check has not yet succeeded, not on every routine open.
//!
//! A check that fails (the main file can't be read steadily) is answered from memory for
//! [`RETRY_AFTER`], so a slow file costs one bounded read per period, not one per open. A
//! failed check is never a finding: only a check that completed and found another generation
//! is. Reads of a store that keep failing for [`UNSETTLED_LIMIT`] with no success in between
//! (main-file checks, opens and inspections that could not finish) are reported as
//! unreadable ([`read_failed`]) until one succeeds.
use crate::paths::Paths;
use nbm_journal::witness::read_gen;
use nbm_store::{open_store, OpenMode, Store, StoreError};
use nbm_types::RealmId;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// What a store's verdict was reached against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    dev: u64,
    ino: u64,
    ctime: (i64, i64),
    gen: [u8; 32],
}

/// How long a failed check is answered from memory before the main file is read again.
pub const RETRY_AFTER: Duration = Duration::from_secs(5);
/// How long reads of a store may keep failing before it is reported as unreadable.
pub const UNSETTLED_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
enum Verdict {
    Owned(Key),
    /// The last check of this file (device, inode) failed at `last`.
    Failing {
        file: (u64, u64),
        last: Instant,
        why: String,
    },
}

/// Verdicts by store path (a path names one realm under one root).
static VERDICTS: Mutex<BTreeMap<PathBuf, Verdict>> = Mutex::new(BTreeMap::new());

fn verdicts() -> MutexGuard<'static, BTreeMap<PathBuf, Verdict>> {
    VERDICTS.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(any(test, feature = "test-hooks"))]
static READS: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

/// How many times admin has read the main file of the store at `path` in this process.
#[cfg(any(test, feature = "test-hooks"))]
#[must_use]
pub fn main_file_reads(path: &Path) -> usize {
    READS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(path)
        .copied()
        .unwrap_or(0)
}

/// Since when reads of each store have kept failing, by store path.
static FAILING_SINCE: Mutex<BTreeMap<PathBuf, Instant>> = Mutex::new(BTreeMap::new());

fn failing_since() -> MutexGuard<'static, BTreeMap<PathBuf, Instant>> {
    FAILING_SINCE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Notes that a read of the store at `path` could not finish for now, and returns whether
/// its reads have kept failing for [`UNSETTLED_LIMIT`] (the store reads as unreadable).
pub(crate) fn read_failed(path: &Path) -> bool {
    let since = *failing_since()
        .entry(path.to_path_buf())
        .or_insert_with(Instant::now);
    since.elapsed() >= UNSETTLED_LIMIT
}

/// Notes that a read of the store at `path` finished.
pub(crate) fn read_finished(path: &Path) {
    failing_since().remove(path);
}

/// Test hook: makes the failed checks and reads of the store at `path` look `by` older.
#[cfg(any(test, feature = "test-hooks"))]
pub fn age_failures(path: &Path, by: Duration) {
    if let Some(Verdict::Failing { last, .. }) = verdicts().get_mut(path) {
        *last = last.checked_sub(by).unwrap_or(*last);
    }
    if let Some(since) = failing_since().get_mut(path) {
        *since = since.checked_sub(by).unwrap_or(*since);
    }
}

fn key(store: &Path, gen: Option<[u8; 32]>) -> Option<Key> {
    let m = std::fs::symlink_metadata(store).ok()?;
    Some(Key {
        dev: m.dev(),
        ino: m.ino(),
        ctime: (m.ctime(), m.ctime_nsec()),
        gen: gen?,
    })
}

/// The `-wal` beside `store` may hold frames.
fn has_frames(store: &Path) -> bool {
    let wal = store.with_file_name(format!(
        "{}-wal",
        store
            .file_name()
            .map_or_else(Default::default, |n| n.to_string_lossy())
    ));
    // Anything but an absent or empty regular file goes to the guard, which decides.
    match std::fs::symlink_metadata(wal) {
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        Ok(m) => !(m.file_type().is_file() && m.len() == 0),
    }
}

/// The answer for a store whose last check failed.
fn unsettled(store: &Path, why: &str) -> StoreError {
    StoreError::Io {
        path: store.to_path_buf(),
        source: std::io::Error::other(why.to_owned()),
    }
}

/// Refuses a `-wal` that isn't the store's own. With `fresh` the main file is always read;
/// otherwise a verdict reached against the same file and witness generation is reused, and a
/// failed check is answered from memory for [`RETRY_AFTER`].
///
/// # Errors
/// `Tampered` for a `-wal` that isn't the store's own; `Io` when the main file could not be
/// read steadily (read again on a later check).
pub(crate) fn own_wal(paths: &Paths, id: &RealmId, fresh: bool) -> Result<(), StoreError> {
    let store = paths.store(id);
    if !has_frames(&store) {
        return Ok(());
    }
    let gen = read_gen(&paths.witness_dir(), id).ok().flatten();
    // Stamped before the read: a file changed after the stamp has another change time, so
    // the next check reads again.
    let key = key(&store, gen);
    let file = key.map(|k| (k.dev, k.ino));
    match verdicts().get(&store) {
        Some(Verdict::Owned(k)) if !fresh && Some(*k) == key => return Ok(()),
        Some(Verdict::Failing { file: f, last, why })
            if Some(*f) == file && !fresh && last.elapsed() < RETRY_AFTER =>
        {
            return Err(unsettled(&store, why));
        }
        _ => {}
    }
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let mut reads = READS.lock().unwrap_or_else(PoisonError::into_inner);
        let n = reads.entry(store.clone()).or_insert(0);
        *n = n.saturating_add(1);
    }
    let read = nbm_store::wal_guard::refuse_foreign_wal(&store, id, gen);
    let mut v = verdicts();
    match read {
        Ok(()) => {
            match key {
                Some(k) => v.insert(store, Verdict::Owned(k)),
                None => v.remove(&store),
            };
            Ok(())
        }
        Err(StoreError::Io { .. }) => {
            let why = read.err().map(|e| e.to_string()).unwrap_or_default();
            let answer = unsettled(&store, &why);
            match file {
                Some(file) => v.insert(
                    store,
                    Verdict::Failing {
                        file,
                        last: Instant::now(),
                        why,
                    },
                ),
                None => v.remove(&store),
            };
            Err(answer)
        }
        Err(e) => {
            v.remove(&store);
            Err(e)
        }
    }
}

/// Opens the store of `id` for admin, after checking that a `-wal` with frames beside it is
/// its own. Every admin open of a realm's store goes through here (a test holds nbm-admin to
/// that), so no path opens a put-back store with another store's `-wal` in place.
///
/// # Errors
/// As [`own_wal`], then as `open_store` in Admin mode.
pub(crate) fn open_checked(paths: &Paths, id: &RealmId) -> Result<Store, StoreError> {
    own_wal(paths, id, false)?;
    open_store(&paths.store(id), id, OpenMode::Admin)
}

/// Opens the store of `id` in place for a `restore.finalise` that resumes before its seal,
/// only while its main file carries `generation` (the one the open finalise intent recorded
/// at check 2). Until the seal that intent, not the witness, names the store's generation,
/// and check 2 refused any `-wal` with frames, so frames beside that main file come from
/// the finalise's own steps. Closing the store, or an open that fails its checks, leaves the
/// `-wal` as it is. `None` for any other main file, whose `-wal` stays untouched.
///
/// # Errors
/// `Io` when the main file could not be read steadily; then as `open_store` in Admin mode.
pub(crate) fn open_resuming_finalise(
    paths: &Paths,
    id: &RealmId,
    generation: &str,
) -> Result<Option<Store>, StoreError> {
    let path = paths.store(id);
    match nbm_store::wal_guard::main_file_generation(&path, id) {
        Ok(g) if nbm_store::witness::hex32(&g) == generation => {
            // No checkpoint on close is set before anything is read, so an open whose checks
            // fail leaves the frames where they are too.
            Ok(Some(nbm_store::open_store_keeping_wal(&path, id)?))
        }
        Ok(_) | Err(StoreError::Tampered(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    /// Only this module opens a realm's store in nbm-admin's own code.
    #[test]
    fn every_admin_store_open_checks_the_wal_first() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src];
        let mut found = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "wal_verdict.rs"
                {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                if text.contains("open_store(") {
                    found.push(path.display().to_string());
                }
            }
        }
        assert!(
            found.is_empty(),
            "open the store with open_checked: {found:?}"
        );
    }
}

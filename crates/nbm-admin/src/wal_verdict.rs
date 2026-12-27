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
/// its reads have kept failing for [`UNSETTLED_LIMIT`] (the store reads as unreadable). Only
/// a read that finishes ([`read_finished`]) ends the run, however far apart the failed reads
/// are, so a store that stays unreadable is reported as such to a reader that polls slowly.
pub(crate) fn read_failed(path: &Path) -> bool {
    let now = Instant::now();
    let since = *failing_since().entry(path.to_path_buf()).or_insert(now);
    now.saturating_duration_since(since) >= UNSETTLED_LIMIT
}

/// Notes that a read of the store at `path` finished.
pub(crate) fn read_finished(path: &Path) {
    failing_since().remove(path);
}

/// Test hook: makes the failed checks of the store at `path`, and the start of its run of
/// failed reads, look `by` older, as if its reads had kept failing over that time.
#[cfg(any(test, feature = "test-hooks"))]
pub fn age_failures(path: &Path, by: Duration) {
    if let Some(Verdict::Failing { last, .. }) = verdicts().get_mut(path) {
        *last = last.checked_sub(by).unwrap_or(*last);
    }
    if let Some(since) = failing_since().get_mut(path) {
        *since = since.checked_sub(by).unwrap_or(*since);
    }
}

/// Test hook: as if the store's reads had kept failing for `by` and the last failure was
/// `by` ago too, with nothing read since; only a finished read ends a run, so this is
/// [`age_failures`].
#[cfg(any(test, feature = "test-hooks"))]
pub fn quiet_failures(path: &Path, by: Duration) {
    age_failures(path, by);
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

fn wal_of(store: &Path) -> PathBuf {
    store.with_file_name(format!(
        "{}-wal",
        store
            .file_name()
            .map_or_else(Default::default, |n| n.to_string_lossy())
    ))
}

/// The `-wal` beside `store` may hold frames.
fn has_frames(store: &Path) -> bool {
    // Anything but an absent or empty regular file goes to the guard, which decides.
    match std::fs::symlink_metadata(wal_of(store)) {
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        Ok(m) => !(m.file_type().is_file() && m.len() == 0),
    }
}

/// The largest `-wal` admin opens a store beside, whatever the store's size: well past what
/// `front`'s writes between checkpoints leave.
pub const WAL_CEILING: u64 = 256 << 20;

/// Refuses, for now, a `-wal` larger than [`WAL_CEILING`] and twice the main file's length,
/// counting at most `nbm_store::snapshot::STORE_CAP_BYTES` of it (a length extended with holes
/// lifts the bound no further). Opening a store reads every frame of its `-wal` in one step
/// that no deadline reaches, so the size is checked first; a `-wal` that big only lasts while
/// something keeps it from being checkpointed. Both sizes come from the file names alone:
/// no descriptor of a store's file is opened (and closed) outside SQLite.
fn refuse_oversized_wal(store: &Path) -> Result<(), StoreError> {
    let Ok(wal) = std::fs::symlink_metadata(wal_of(store)) else {
        return Ok(());
    };
    let main = std::fs::symlink_metadata(store).map_or(0, |m| m.len());
    let most = WAL_CEILING.max(
        main.min(nbm_store::snapshot::STORE_CAP_BYTES)
            .saturating_mul(2),
    );
    if wal.len() > most {
        return Err(unsettled(
            store,
            &format!(
                "its -wal is {} bytes, more than the {most} admin opens a store beside; it is checked again on the next read",
                wal.len()
            ),
        ));
    }
    Ok(())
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
/// read steadily or the `-wal` is too large to open (read again on a later check).
pub(crate) fn own_wal(paths: &Paths, id: &RealmId, fresh: bool) -> Result<(), StoreError> {
    let store = paths.store(id);
    if !has_frames(&store) {
        return Ok(());
    }
    // No main file: the store is missing, and nothing may open the name after this answer.
    if let Err(source) = store.symlink_metadata() {
        return Err(StoreError::Io {
            path: store,
            source,
        });
    }
    refuse_oversized_wal(&store)?;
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
    let read = match nbm_store::wal_guard::refuse_foreign_wal(&store, id, gen) {
        Err(e @ (StoreError::Tampered(_) | StoreError::Io { .. })) => {
            finish_cut_checkpoint(&store, id, gen, e)
        }
        read => read,
    };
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

/// A main file judged alone as another store's, or not read steadily, beside a `-wal` with
/// frames may be this store's own with a checkpoint cut short (`nbm_store::cut_checkpoint`).
/// When its `meta` row carries the witness generation the checkpoint is finished under
/// admin's own open, which checks the store with its frames, and the main file is checked
/// again. Otherwise the first verdict (`first`) stands, except that a tampered verdict whose
/// `meta` row can't be read becomes a check that could not finish.
fn finish_cut_checkpoint(
    store: &Path,
    id: &RealmId,
    gen: Option<[u8; 32]>,
    first: StoreError,
) -> Result<(), StoreError> {
    let trusted: Vec<[u8; 32]> = gen.into_iter().collect();
    match nbm_store::cut_checkpoint::finish_cut_checkpoint(store, id, &trusted) {
        Ok(true) => {
            eprintln!(
                "admin: {}: a checkpoint cut short was finished; the store is checked again",
                store.display()
            );
            // The main file itself, whatever the `-wal` still holds.
            match nbm_store::wal_guard::main_file_generation(store, id)? {
                g if Some(g) == gen => Ok(()),
                _ => Err(first),
            }
        }
        Ok(false) => Err(first),
        Err(e @ StoreError::Tampered(_)) => Err(e),
        Err(e) => match first {
            StoreError::Tampered(_) => Err(unsettled(store, &e.to_string())),
            first => Err(first),
        },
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

/// Opens the store of `id` in place for a `restore.finalise` that resumes, only while its
/// main file's `meta` row carries one of `generations`: the one the open finalise intent
/// recorded at check 2, or the one its seal writes (G′, when the seal's checkpoint was cut
/// short after the `meta` page). Until the seal that intent, not the witness, names the
/// store's generation, and check 2 refused any `-wal` with frames, so frames beside that main
/// file come from the finalise's own steps. The row is read without the schema check, since a
/// checkpoint cut short can leave the main file failing it alone; the open then checks the
/// store with its frames. Closing the store, or an open that fails its checks, leaves the
/// `-wal` as it is. `None` for any other main file, whose `-wal` stays untouched.
///
/// # Errors
/// `Io` when the main file's `meta` row can't be read for now; then as `open_store` in Admin
/// mode.
pub(crate) fn open_resuming_finalise(
    paths: &Paths,
    id: &RealmId,
    generations: [&str; 2],
) -> Result<Option<Store>, StoreError> {
    let path = paths.store(id);
    let m = match nbm_store::cut_checkpoint::main_file_meta(&path, id) {
        Ok(m) => m,
        Err(StoreError::Tampered(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    if !generations.contains(&nbm_store::witness::hex32(&m.generation).as_str()) {
        return Ok(None);
    }
    // No checkpoint on close is set before anything is read, so an open whose checks fail
    // leaves the frames where they are.
    Ok(Some(nbm_store::open_store(
        &path,
        id,
        nbm_store::OpenMode::Admin,
    )?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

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

    /// A main file extended with a hole lifts the `-wal` bound no further than twice the
    /// largest store, and the bound is measured without opening either file.
    #[test]
    fn a_main_file_extended_with_a_hole_lifts_the_wal_bound_only_to_the_cap() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("s.sqlite");
        std::fs::File::create(&store)
            .unwrap()
            .set_len(64 << 30)
            .unwrap();
        let wal = std::fs::File::create(super::wal_of(&store)).unwrap();
        let cap = nbm_store::snapshot::STORE_CAP_BYTES;
        wal.set_len(2 * cap).unwrap();
        super::refuse_oversized_wal(&store).unwrap();
        wal.set_len(2 * cap + 1).unwrap();
        assert!(super::refuse_oversized_wal(&store).is_err());
        // A small store keeps the fixed bound.
        std::fs::File::create(&store)
            .unwrap()
            .set_len(4096)
            .unwrap();
        wal.set_len(super::WAL_CEILING + 1).unwrap();
        assert!(super::refuse_oversized_wal(&store).is_err());
    }
}

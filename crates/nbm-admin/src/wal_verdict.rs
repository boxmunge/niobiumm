//! Whether a store's `-wal` is its own (`nbm_store::wal_guard`), remembered per store for this
//! process. The answer depends only on the main file carrying the witness generation, and
//! that changes only when the file is replaced (a new inode) or admin itself writes a new
//! generation (which the witness then records). So a store found to own its `-wal` is not
//! read again while its file's device, inode and witness generation are unchanged: the
//! unlocked main-file read then runs at start-up, after a restore or a swap of the file, and
//! for a realm whose check has not yet succeeded, not on every routine inspection.
use crate::paths::Paths;
use nbm_journal::witness::read_gen;
use nbm_store::StoreError;
use nbm_types::RealmId;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// What a store's verdict was reached against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    dev: u64,
    ino: u64,
    gen: [u8; 32],
}

/// Stores found to own their `-wal`, by store path (a path names one realm under one root).
static VERIFIED: Mutex<BTreeMap<PathBuf, Key>> = Mutex::new(BTreeMap::new());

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

fn key(store: &Path, gen: Option<[u8; 32]>) -> Option<Key> {
    let m = std::fs::symlink_metadata(store).ok()?;
    Some(Key {
        dev: m.dev(),
        ino: m.ino(),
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

/// Refuses a `-wal` that isn't the store's own. With `fresh` the main file is always read
/// (finalise and the start-up fold, where the store may just have been put back); otherwise
/// a verdict reached against the same file and witness generation is reused.
///
/// # Errors
/// `Tampered` for a `-wal` that isn't the store's own; `Io` when the main file could not be
/// read steadily (nothing is remembered, so the next check reads again).
pub(crate) fn own_wal(paths: &Paths, id: &RealmId, fresh: bool) -> Result<(), StoreError> {
    let store = paths.store(id);
    if !has_frames(&store) {
        return Ok(());
    }
    let gen = read_gen(&paths.witness_dir(), id).ok().flatten();
    // Stamped before the read: a file swapped in after the stamp has another inode, so the
    // next check reads again.
    let key = key(&store, gen);
    let mut verified = VERIFIED.lock().unwrap_or_else(PoisonError::into_inner);
    if !fresh && key.is_some() && verified.get(&store) == key.as_ref() {
        return Ok(());
    }
    verified.remove(&store);
    drop(verified);
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let mut reads = READS.lock().unwrap_or_else(PoisonError::into_inner);
        let n = reads.entry(store.clone()).or_insert(0);
        *n = n.saturating_add(1);
    }
    let read = nbm_store::wal_guard::refuse_foreign_wal(&store, id, gen);
    if let (Ok(()), Some(k)) = (&read, key) {
        VERIFIED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(store, k);
    }
    read
}

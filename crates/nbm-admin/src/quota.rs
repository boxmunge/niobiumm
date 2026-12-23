//! The per-realm journal quota. A realm journal past [`JOURNAL_QUOTA_BYTES`] is marked with
//! `witness/<realm_id>.journal-full`, and while that marker exists `front` refuses changes
//! that grant access. Nothing is ever refused on the revoking side: `admin` keeps journaling
//! every staged row and every op of the realm, so `member.disable` and the other revocations
//! work whatever the journal's size. Health warns from [`JOURNAL_WARN_BYTES`] on.
use crate::paths::Paths;
use nbm_store::witness::{witness_journal_full_path, WITNESS_MODE};
use nbm_types::fsutil::atomic_write;
use nbm_types::RealmId;
use std::io;
use std::path::Path;

/// The size past which a realm journal stops accepting changes that grant access.
pub const JOURNAL_QUOTA_BYTES: u64 = 1 << 30;

/// The size from which health warns that the quota is near.
pub const JOURNAL_WARN_BYTES: u64 = JOURNAL_QUOTA_BYTES / 4 * 3;

/// How a journal of `bytes` stands against `quota`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Under,
    Near,
    Over,
}

#[must_use]
pub fn standing(bytes: u64, quota: u64) -> Standing {
    if bytes >= quota {
        Standing::Over
    } else if bytes >= (quota / 4).saturating_mul(3) {
        Standing::Near
    } else {
        Standing::Under
    }
}

/// The realm journal's size in bytes.
///
/// # Errors
/// Any I/O error reading the file's metadata.
pub fn journal_bytes(paths: &Paths, id: &RealmId) -> io::Result<u64> {
    std::fs::metadata(paths.realm_journal(id)).map(|m| m.len())
}

/// Creates or removes the realm's journal-full marker to match `bytes` against `quota`.
/// Returns whether the realm is over its quota.
///
/// # Errors
/// Any I/O error creating or removing the marker.
pub fn set_marker(witness_dir: &Path, id: &RealmId, bytes: u64, quota: u64) -> io::Result<bool> {
    let path = witness_journal_full_path(witness_dir, id);
    let over = standing(bytes, quota) == Standing::Over;
    if over {
        if !path.exists() {
            atomic_write(&path, b"", WITNESS_MODE)?;
        }
    } else {
        match std::fs::remove_file(&path) {
            Ok(()) => std::fs::File::open(witness_dir)?.sync_all()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(over)
}

/// After a flush: brings the realm's marker up to date and logs loudly when it is over.
pub(crate) fn after_flush(paths: &Paths, id: &RealmId) {
    let marked = journal_bytes(paths, id)
        .and_then(|bytes| set_marker(&paths.witness_dir(), id, bytes, JOURNAL_QUOTA_BYTES));
    match marked {
        Ok(false) => {}
        Ok(true) => eprintln!(
            "admin: the journal of {id} is over its {JOURNAL_QUOTA_BYTES}-byte quota; front refuses changes that grant access until it is under"
        ),
        Err(e) => eprintln!(
            "admin: the journal quota marker of {id} could not be updated: {e}; front's guard may be stale"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rid() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
    }

    #[test]
    fn standing_bands() {
        assert_eq!(standing(0, 100), Standing::Under);
        assert_eq!(standing(74, 100), Standing::Under);
        assert_eq!(standing(75, 100), Standing::Near);
        assert_eq!(standing(100, 100), Standing::Over);
        assert_eq!(JOURNAL_WARN_BYTES, JOURNAL_QUOTA_BYTES / 4 * 3);
    }

    #[test]
    fn marker_follows_the_journal_size() {
        let dir = tempfile::tempdir().unwrap();
        let marker = witness_journal_full_path(dir.path(), &rid());
        assert!(set_marker(dir.path(), &rid(), 100, 100).unwrap());
        assert!(marker.exists());
        assert!(nbm_store::witness::journal_full(dir.path(), &rid()).unwrap());
        assert!(set_marker(dir.path(), &rid(), 101, 100).unwrap());
        assert!(!set_marker(dir.path(), &rid(), 99, 100).unwrap());
        assert!(!marker.exists());
        assert!(!set_marker(dir.path(), &rid(), 0, 100).unwrap());
    }
}

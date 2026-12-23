//! The per-realm journal quota: the realm's `journal_quota_mib` limit (1 GiB unless the owner
//! sets it with `realm.apply`). A realm journal past it is marked with
//! `witness/<realm_id>.journal-full`, and while that marker exists `front` refuses changes
//! that grant access. Nothing is ever refused on the revoking side: `admin` keeps journaling
//! every staged row and every op of the realm, so `member.disable` and the other revocations
//! work whatever the journal's size. Health warns from three quarters of the quota on.
use crate::paths::Paths;
use nbm_store::limits::Effective;
use nbm_store::read_config;
use nbm_store::witness::{self, witness_journal_full_path};
use nbm_types::{NbmError, RealmId};
use std::io;
use std::path::Path;

/// The realm's quota in bytes.
#[must_use]
pub fn quota_bytes(limits: &Effective) -> u64 {
    u64::from(limits.journal_quota_mib).saturating_mul(mib())
}

#[cfg(not(feature = "test-hooks"))]
fn mib() -> u64 {
    1 << 20
}

/// Test hook: `NBM_TEST_QUOTA_UNIT_BYTES` is the size of one quota "MiB", so a test can pass
/// the smallest settable quota with a small journal. A value that doesn't parse panics.
#[cfg(feature = "test-hooks")]
#[allow(clippy::expect_used)]
fn mib() -> u64 {
    std::env::var("NBM_TEST_QUOTA_UNIT_BYTES").map_or(1 << 20, |v| {
        v.parse()
            .expect("NBM_TEST_QUOTA_UNIT_BYTES must be a number of bytes")
    })
}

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
    let over = standing(bytes, quota) == Standing::Over;
    witness::set_marker(&witness_journal_full_path(witness_dir, id), over)?;
    Ok(over)
}

/// The realm's quota, from its configuration.
///
/// # Errors
/// The configuration can't be read.
pub fn realm_quota(paths: &Paths, id: &RealmId) -> Result<u64, NbmError> {
    read_config(&paths.config(id), id).map(|c| quota_bytes(&c.realm.effective_limits()))
}

/// After a flush or a `realm.apply`: brings the realm's marker up to date and logs loudly when
/// it is over.
pub(crate) fn after_flush(paths: &Paths, id: &RealmId) {
    let quota = match realm_quota(paths, id) {
        Ok(q) => q,
        Err(e) => {
            eprintln!(
                "admin: the journal quota of {id} could not be read: {}; its marker is left as it is",
                e.message
            );
            return;
        }
    };
    let marked = journal_bytes(paths, id)
        .and_then(|bytes| set_marker(&paths.witness_dir(), id, bytes, quota));
    match marked {
        Ok(false) => {}
        Ok(true) => eprintln!(
            "admin: the journal of {id} is over its {quota}-byte quota; front refuses changes that grant access until it is under or the quota is raised"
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
    }

    #[test]
    fn the_quota_follows_the_realm_limit() {
        let default = nbm_store::limits::Limits::default().effective();
        assert_eq!(quota_bytes(&default), 1 << 30);
        let set = nbm_store::limits::Limits {
            journal_quota_mib: Some(2048),
            ..Default::default()
        };
        assert_eq!(quota_bytes(&set.effective()), 2 << 30);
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

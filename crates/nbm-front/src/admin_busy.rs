//! Waiting for a running admin operation before a change that grants access.
//!
//! While a realm has an admin intent record other than a plain flush, front refuses changes
//! that grant access (`stage.rs`). A record younger than [`RUNNING_AGE`] may belong to an op
//! that is still running (a finalise or a large apply can take many seconds); `admin` itself
//! treats only older records as interrupted and finishes them. So a write that may grant
//! access waits, holding nothing, while the record looks like a running op's, for at most
//! [`WAIT`] in all, and then tries again; an interrupted op's record is refused at once. A
//! write that grants nothing never waits. Nothing here sleeps while holding the store's
//! write lock.
use nbm_store::witness::{intent_op, witness_intent_path, FLUSH_INTENT_OP};
use nbm_types::RealmId;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// The longest a write that may grant access waits for running admin ops, in all.
pub const WAIT: Duration = Duration::from_secs(5);
/// A record at least this old is an interrupted op's: `admin` retries those (its recovery
/// retry age).
pub const RUNNING_AGE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);

/// The realm's admin record, as a granting write sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Record {
    /// No record, or a plain flush's.
    Clear,
    /// A record young enough to be a running op's.
    Running,
    /// A record an interrupted op left, or one that can't be read.
    Interrupted,
}

/// What identifies one version of a record file: `admin` replaces a record whole (a new
/// inode), so an unchanged inode, size and time is the record already read.
type FileKey = (u64, u64, SystemTime);

/// The last `op` read per realm, with the file version it was read from, so a poll of a
/// record that has not changed costs a `stat`, never another read of the record. Bounded by
/// the realms `front` serves.
static SEEN: Mutex<BTreeMap<RealmId, (FileKey, String)>> = Mutex::new(BTreeMap::new());

fn file_key(path: &Path) -> std::io::Result<Option<FileKey>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some((m.ino(), m.len(), m.modified()?))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The realm's open record's `op` and time; `Ok(None)` when there is none.
fn open_op(witness_dir: &Path, realm_id: &RealmId) -> Result<Option<(String, SystemTime)>, ()> {
    let path = witness_intent_path(witness_dir, realm_id);
    let Some(key) = file_key(&path).map_err(drop)? else {
        return Ok(None);
    };
    let mut seen = SEEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((k, op)) = seen.get(realm_id).filter(|(k, _)| *k == key) {
        return Ok(Some((op.clone(), k.2)));
    }
    drop(seen);
    let Some(op) = intent_op(witness_dir, realm_id).map_err(drop)? else {
        return Ok(None);
    };
    // Remembered only when the file read is still the one first looked at.
    if file_key(&path).map_err(drop)? == Some(key) {
        seen = SEEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        seen.insert(*realm_id, (key, op.clone()));
    }
    Ok(Some((op, key.2)))
}

/// What the realm's admin record says about granting now.
pub(crate) fn record(witness_dir: &Path, realm_id: &RealmId) -> Record {
    match open_op(witness_dir, realm_id) {
        Ok(None) => Record::Clear,
        Ok(Some((op, _))) if op == FLUSH_INTENT_OP => Record::Clear,
        Err(()) => Record::Interrupted,
        // A time in the future (a clock step) reads as running; the wait is bounded.
        Ok(Some((_, modified))) => match modified.elapsed() {
            Ok(age) if age >= RUNNING_AGE => Record::Interrupted,
            _ => Record::Running,
        },
    }
}

/// Waits, holding nothing, while the realm's record looks like a running op's, until
/// `deadline` at the latest.
pub(crate) async fn settle(witness_dir: &Path, realm_id: &RealmId, deadline: Instant) {
    while Instant::now() < deadline && record(witness_dir, realm_id) == Record::Running {
        tokio::time::sleep(POLL).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rid() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
    }

    /// A poll of an unchanged record is answered from what was read; a replaced record is
    /// read again.
    #[test]
    fn an_unchanged_record_is_read_once() {
        let d = tempfile::tempdir().unwrap();
        let path = witness_intent_path(d.path(), &rid());
        assert_eq!(record(d.path(), &rid()), Record::Clear);
        std::fs::write(&path, br#"{"op":"member.disable","lines":[]}"#).unwrap();
        assert_eq!(record(d.path(), &rid()), Record::Running);
        // The same file, its contents changed in place without a new size or time: the
        // remembered op stands, so the record was not read again.
        let key = file_key(&path).unwrap().unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        std::os::unix::fs::FileExt::write_at(&f, b"\"flush\"      ", 6).unwrap();
        f.set_modified(key.2).unwrap();
        assert_eq!(file_key(&path).unwrap().unwrap(), key);
        assert_eq!(record(d.path(), &rid()), Record::Running);
        // Replaced whole, as admin does: read again.
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, br#"{"op":"flush","lines":[]}"#).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        assert_eq!(record(d.path(), &rid()), Record::Clear);
    }
}

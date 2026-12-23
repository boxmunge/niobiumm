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
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant};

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

/// What the realm's admin record says about granting now.
pub(crate) fn record(witness_dir: &Path, realm_id: &RealmId) -> Record {
    match intent_op(witness_dir, realm_id) {
        Ok(None) => return Record::Clear,
        Ok(Some(op)) if op == FLUSH_INTENT_OP => return Record::Clear,
        Ok(Some(_)) => {}
        Err(_) => return Record::Interrupted,
    }
    let modified = std::fs::symlink_metadata(witness_intent_path(witness_dir, realm_id))
        .and_then(|m| m.modified());
    match modified {
        // Removed since it was read: the op ended.
        Err(e) if e.kind() == ErrorKind::NotFound => Record::Clear,
        Err(_) => Record::Interrupted,
        // A time in the future (a clock step) reads as running; the wait is bounded.
        Ok(t) => match t.elapsed() {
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

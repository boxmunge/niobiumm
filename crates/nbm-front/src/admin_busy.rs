//! Waiting out an admin operation's record before a write takes the realm's write lock.
//!
//! An uninterrupted admin op removes its intent record within milliseconds of its store
//! commit (or, for a key change, of making its keys). Before taking the lock, a write gives
//! such a record up to [`WAIT`] to clear, without holding anything ([`settle`]). A grant that
//! still finds a record inside its transaction (admin's next op may have started in
//! between) gives it the same time there ([`clears_in_txn`]): admin needs no store lock to
//! remove a record, so that wait can't block it. Once one write has waited the full time on
//! a record, that record is an interrupted op's: later writes don't wait on it again, so
//! grants are refused at once and nothing holds the lock waiting.
use nbm_store::witness::{intent_op, witness_intent_path, FLUSH_INTENT_OP};
use nbm_types::RealmId;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// How long a write waits, outside its transaction, for a record to clear.
pub const WAIT: Duration = Duration::from_millis(1000);
const POLL: Duration = Duration::from_millis(20);

/// One record file: inode and modification time in nanoseconds.
type Identity = (u64, i64, i64);

/// The record each realm last waited out in full. One entry per realm this front serves.
static WAITED_OUT: Mutex<Option<HashMap<RealmId, Identity>>> = Mutex::new(None);

/// The identity of the realm's open record, if it names an op other than a plain flush. A
/// record that can't be read counts as open (the transaction's check refuses it).
fn open_record(witness_dir: &Path, realm_id: &RealmId) -> Option<Identity> {
    match intent_op(witness_dir, realm_id) {
        Ok(None) => return None,
        Ok(Some(op)) if op == FLUSH_INTENT_OP => return None,
        Ok(Some(_)) | Err(_) => {}
    }
    let m = std::fs::symlink_metadata(witness_intent_path(witness_dir, realm_id)).ok()?;
    Some((m.ino(), m.mtime(), m.mtime_nsec()))
}

fn waited_out(realm_id: &RealmId) -> Option<Identity> {
    let g = WAITED_OUT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    g.as_ref().and_then(|m| m.get(realm_id).copied())
}

fn remember(realm_id: RealmId, id: Identity) {
    let mut g = WAITED_OUT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    g.get_or_insert_with(HashMap::new).insert(realm_id, id);
}

/// Waits, holding nothing, until the realm has no open admin record, for at most [`WAIT`]
/// per record (a record replaced while waiting, as admin moves on, gets its own wait, once);
/// not at all for a record already waited out in full. Never fails: the transaction's own
/// check decides.
pub async fn settle(witness_dir: &Path, realm_id: &RealmId) {
    for _ in 0..2 {
        let Some(first) = open_record(witness_dir, realm_id) else {
            return;
        };
        if waited_out(realm_id) == Some(first) {
            return;
        }
        let mut waited = Duration::ZERO;
        loop {
            if waited >= WAIT {
                remember(*realm_id, first);
                return;
            }
            tokio::time::sleep(POLL).await;
            waited = waited.saturating_add(POLL);
            match open_record(witness_dir, realm_id) {
                None => return,
                Some(now) if now != first => break,
                Some(_) => {}
            }
        }
    }
}

/// Inside a grant's transaction: whether the realm's open admin record (if any) clears within
/// [`WAIT`]. A record already waited out in full doesn't clear, and isn't waited on again.
pub(crate) fn clears_in_txn(witness_dir: &Path, realm_id: &RealmId) -> bool {
    // A record replaced while waiting gets its own wait, once.
    for _ in 0..2 {
        let Some(first) = open_record(witness_dir, realm_id) else {
            return true;
        };
        if waited_out(realm_id) == Some(first) {
            return false;
        }
        let mut waited = Duration::ZERO;
        loop {
            if waited >= WAIT {
                remember(*realm_id, first);
                return false;
            }
            std::thread::sleep(POLL);
            waited = waited.saturating_add(POLL);
            match open_record(witness_dir, realm_id) {
                None => return true,
                Some(now) if now != first => break,
                Some(_) => {}
            }
        }
    }
    open_record(witness_dir, realm_id).is_none()
}

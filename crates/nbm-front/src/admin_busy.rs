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
//!
//! While a `member.disable` or `member.reinvite` record is open, that member's sign-ins,
//! sessions, gate sessions and token grants are refused; while a `client.rotate` record with
//! `revoke_families` is open, that client's token grants are ([`ending`]). A record that
//! can't be read refuses all of them in the realm with `503`.
use crate::log::{Level, Line, Logger};
use crate::realm_ctx::RealmCtx;
use nbm_store::witness::{
    intent_head, unreadable_fix, witness_intent_path, IntentHead, WitnessError, FLUSH_INTENT_OP,
};
use nbm_store::StoreError;
use nbm_types::{ErrorCode, Label, NbmError, RealmId, RealmSlug, UserId};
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
/// inode), so an unchanged inode, size, time and change time is the record already read.
type FileKey = (u64, u64, SystemTime, (i64, i64));

/// The last record read per realm, with the file version it was read from, so a poll of a
/// record that has not changed costs a `stat`, never another read of the record. A realm's
/// entry goes once its record is gone, so a reused inode is never taken for it. Bounded by
/// the realms `front` serves.
static SEEN: Mutex<BTreeMap<RealmId, (FileKey, IntentHead)>> = Mutex::new(BTreeMap::new());

fn seen() -> std::sync::MutexGuard<'static, BTreeMap<RealmId, (FileKey, IntentHead)>> {
    SEEN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn file_key(path: &Path) -> Result<Option<FileKey>, WitnessError> {
    let io = |source| WitnessError::Io {
        path: path.to_path_buf(),
        source,
    };
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some((
            m.ino(),
            m.len(),
            m.modified().map_err(io)?,
            (m.ctime(), m.ctime_nsec()),
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(e)),
    }
}

/// The realm's open record and its time; `Ok(None)` when there is none.
fn open_op(
    witness_dir: &Path,
    realm_id: &RealmId,
) -> Result<Option<(IntentHead, SystemTime)>, WitnessError> {
    let path = witness_intent_path(witness_dir, realm_id);
    let Some(key) = file_key(&path)? else {
        seen().remove(realm_id);
        return Ok(None);
    };
    if let Some((k, head)) = seen().get(realm_id).filter(|(k, _)| *k == key) {
        return Ok(Some((head.clone(), k.2)));
    }
    let Some(head) = intent_head(witness_dir, realm_id)? else {
        seen().remove(realm_id);
        return Ok(None);
    };
    // Remembered only when the file read is still the one first looked at.
    if file_key(&path)? == Some(key) {
        seen().insert(*realm_id, (key, head.clone()));
    }
    Ok(Some((head, key.2)))
}

/// Whose access the realm's open record is removing; each refusal it answers is logged.
pub(crate) struct Ending {
    head: Option<IntentHead>,
    witness_dir: std::path::PathBuf,
    logger: Logger,
    realm_id: RealmId,
    slug: RealmSlug,
}

impl Ending {
    /// Whether `user`'s access is being removed (`member.disable`, `member.reinvite`), so
    /// their `what` is refused.
    pub(crate) fn member(&self, user: &UserId, what: &str) -> bool {
        let of = self.head.as_ref().and_then(|h| h.member.as_deref());
        let hit = of == Some(&*user.to_string());
        if hit {
            self.refused(&format!("member {user}"), what);
        }
        hit
    }

    /// Whether the refresh families of the app client `label` are being revoked
    /// (`client.rotate` with `revoke_families`), so its token grants are refused.
    pub(crate) fn families_of(&self, label: Option<&Label>) -> bool {
        let of = self.head.as_ref().and_then(|h| h.families_of.as_deref());
        let hit = of.is_some() && of == label.map(Label::as_str);
        if hit {
            self.refused(
                &format!("app client {}", of.unwrap_or_default()),
                "token grant",
            );
        }
        hit
    }

    /// The record read again, inside a write transaction that grants access: `admin` writes
    /// a removal's record only while it holds the store's write lock, so none can open
    /// between this read and the grant's commit.
    ///
    /// # Errors
    /// The record can't be read (logged as by [`ending`]).
    pub(crate) fn reread(&self) -> Result<Self, StoreError> {
        let head = open_op(&self.witness_dir, &self.realm_id).map_err(|e| {
            unreadable(&self.logger, &self.realm_id, &self.slug, &e);
            StoreError::Witness(e)
        })?;
        Ok(Self {
            head: head.map(|(h, _)| h),
            witness_dir: self.witness_dir.clone(),
            logger: self.logger.clone(),
            realm_id: self.realm_id,
            slug: self.slug.clone(),
        })
    }

    fn refused(&self, whose: &str, what: &str) {
        self.logger.emit_coalesced(
            &format!("access_removal_pending {} {whose} {what}", self.realm_id),
            Line::new(
                Level::Info,
                "access_removal_pending",
                format!("a {what} of {whose} was refused: admin's removal of their access is recorded and not finished yet"),
            )
            .realm(&self.slug),
        );
    }
}

fn unreadable(logger: &Logger, realm_id: &RealmId, slug: &RealmSlug, e: &WitnessError) {
    logger.emit_coalesced(
        &format!("admin_record_unreadable {realm_id}"),
        Line::new(
            Level::Error,
            "admin_record_unreadable",
            format!("admin's record of a change in progress can't be read ({e}), so sign-ins, sessions and token grants of this realm are refused until it can be. {}", unreadable_fix(e)),
        )
        .realm(slug),
    );
}

/// Whose access the realm's open record is removing ([`Ending`]).
///
/// # Errors
/// `realm_not_ready` (`503`) when the record can't be read: whose access it removes is
/// unknown, so nobody in the realm signs in, uses a session or gets tokens until it can be.
/// The log names the file and the fix.
pub(crate) fn ending(realm: &RealmCtx) -> Result<Ending, NbmError> {
    let witness_dir = realm.store.witness_dir();
    match open_op(&witness_dir, &realm.realm_id) {
        Ok(found) => Ok(Ending {
            head: found.map(|(h, _)| h),
            witness_dir,
            logger: realm.logger.clone(),
            realm_id: realm.realm_id,
            slug: realm.slug.clone(),
        }),
        Err(e) => {
            unreadable(&realm.logger, &realm.realm_id, &realm.slug, &e);
            Err(NbmError::new(
                ErrorCode::RealmNotReady,
                None,
                "admin's record of a change in progress can't be read",
                "See front's log for the record and its fix.",
            ))
        }
    }
}

/// What the realm's admin record says about granting now.
pub(crate) fn record(witness_dir: &Path, realm_id: &RealmId) -> Record {
    match open_op(witness_dir, realm_id) {
        Ok(None) => Record::Clear,
        Ok(Some((h, _))) if h.op == FLUSH_INTENT_OP => Record::Clear,
        Err(_) => Record::Interrupted,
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

/// Test helper: replaces the realm's record whole (a new inode), as admin does, with `op`
/// and `args`; `None` puts a directory there, which can't be read as a record.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn put_record(realm: &RealmCtx, rec: Option<(&str, serde_json::Value)>) {
    let path = witness_intent_path(&realm.store.witness_dir(), &realm.realm_id);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&path);
    match rec {
        None => std::fs::create_dir(&path).unwrap(),
        Some((op, args)) => {
            let tmp = path.with_extension("tmp");
            let body = serde_json::json!({"op": op, "args_redacted": args});
            std::fs::write(&tmp, body.to_string()).unwrap();
            std::fs::rename(&tmp, &path).unwrap();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rid() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
    }

    /// A record is remembered per file version; an edit in place (same inode, size and
    /// time) still changes its change time, so it is read again, and a record that is gone
    /// leaves nothing remembered for a reused inode to match.
    #[test]
    fn a_record_is_read_again_once_changed_and_forgotten_once_gone() {
        let d = tempfile::tempdir().unwrap();
        let path = witness_intent_path(d.path(), &rid());
        assert_eq!(record(d.path(), &rid()), Record::Clear);
        std::fs::write(&path, br#"{"op":"realm.prune","lines":[]}"#).unwrap();
        assert_eq!(record(d.path(), &rid()), Record::Running);
        assert!(seen().contains_key(&rid()));
        let key = file_key(&path).unwrap().unwrap();
        // Past the kernel's timestamp granularity, so the change time can move.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        std::os::unix::fs::FileExt::write_at(&f, b"\"flush\"      ", 6).unwrap();
        f.set_modified(key.2).unwrap();
        assert_eq!(record(d.path(), &rid()), Record::Clear);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(record(d.path(), &rid()), Record::Clear);
        assert!(!seen().contains_key(&rid()));
    }
}

//! An interrupted operation left on a realm that is awaiting finalise. Recovery can't finish
//! it there (the restored store is behind the witness head, which recovery refuses as a
//! rollback), so `restore.finalise` takes it over instead of refusing for good: the lines it
//! recorded join the journal when they still chain onto it, so step 7 replays any revocation
//! among them, and the record is set aside beside the intent, never deleted. Everything else
//! such an intent could still do, finalise redoes anyway: it resets every session, family,
//! code and invite (step 6), rebuilds the configuration from the journal (step 8) and
//! replaces every key (step 9).
use super::internal;
use crate::paths::Paths;
use crate::recover::forward::reconcile;
use crate::recover::Fail;
use crate::timefmt::rfc3339;
use nbm_journal::{witness_intent_path, IntentRecord};
use nbm_types::{NbmError, RealmId};

/// Whether finalise takes over an open intent of `op`. A tombstone or a realm creation is
/// decided by the instance journal, so recovery finishes those whatever the store holds.
pub(super) fn takes_over(op: &str) -> bool {
    !matches!(op, "restore.finalise" | "realm.tombstone" | "realm.create")
}

/// Appends `rec`'s lines when they chain onto the journal, then moves the intent aside as
/// `<realm_id>.intent.superseded-<UTC stamp>`. Lines that no longer chain are left out (the
/// checks that follow judge the journal as usual) and stay in the set-aside record.
///
/// # Errors
/// A journal, store or witness file that can't be read or written.
pub(super) fn take_over(
    p: &Paths,
    id: &RealmId,
    slug: &str,
    rec: &IntentRecord,
    now: i64,
) -> Result<(), NbmError> {
    let lines = rec.lines.len();
    let kept = if lines == 0 {
        "it had recorded no journal lines".to_owned()
    } else {
        match reconcile(p, id, rec) {
            Ok(head) => format!("its {lines} journal lines are in the journal, ending at entry {}", head.seq),
            Err(Fail::Tamper(e)) => format!(
                "its {lines} journal lines no longer chain onto the journal and were not appended: {}",
                e.message
            ),
            Err(f) => return Err(f.into_error()),
        }
    };
    let dir = p.witness_dir();
    let from = witness_intent_path(&dir, id);
    let stamp = rfc3339(now)?.replace(['-', ':'], "");
    let to = from.with_file_name(format!("{id}.intent.superseded-{stamp}"));
    let io = |e: std::io::Error| {
        internal(
            format!("{} -> {}: {e}", from.display(), to.display()),
            "Check the witness directory permissions, then run restore.finalise again in a second.",
        )
    };
    if to.symlink_metadata().is_ok() {
        return Err(io(std::io::ErrorKind::AlreadyExists.into()));
    }
    std::fs::rename(&from, &to).map_err(io)?;
    std::fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(io)?;
    eprintln!(
        "admin: restore.finalise of {slug}: the interrupted {} was taken over and its record set aside as {}; {kept}",
        rec.op,
        to.display()
    );
    Ok(())
}

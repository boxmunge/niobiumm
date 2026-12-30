//! `realm.tombstone` of a realm whose unfinished operation nothing retries (set aside at
//! start-up, or a finalise parked on a host): the operation's record moves aside as
//! `witness/<realm_id>.intent.retiring` before the tombstone writes its own, and goes only
//! with the tombstone's clean-up. A tombstone refused before its commit point, or undone by
//! recovery, puts the record back, so the realm keeps what recovery needs to finish the
//! operation. Recovery lists only `*.intent`, so the record is never read while aside.
use crate::paths::Paths;
use nbm_journal::{witness_intent_path, RealmEntry};
use nbm_types::{NbmError, RealmId};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Where the record waits while the tombstone runs.
pub(crate) fn path(paths: &Paths, id: &RealmId) -> PathBuf {
    paths.witness_dir().join(format!("{id}.intent.retiring"))
}

fn fail(from: &Path, to: &Path, e: &std::io::Error) -> NbmError {
    NbmError::internal(
        format!("{} -> {}: {e}", from.display(), to.display()),
        "Check the witness directory permissions; nothing was tombstoned.",
    )
}

fn rename(paths: &Paths, from: &Path, to: &Path) -> Result<(), NbmError> {
    std::fs::rename(from, to).map_err(|e| fail(from, to, &e))?;
    std::fs::File::open(paths.witness_dir())
        .and_then(|d| d.sync_all())
        .map_err(|e| fail(from, to, &e))
}

/// Moves the realm's open intent record aside, if it has one, naming its op in the log.
/// Returns whether the record is an earlier tombstone's that already cut the realm off (step
/// `cut_off`): that one stays in place, so the realm is never offline without a record, and
/// the new run writes over it.
pub(crate) fn move_aside(paths: &Paths, id: &RealmId) -> Result<bool, NbmError> {
    let (op, step) = match nbm_journal::read_intent(&paths.witness_dir(), id) {
        Ok(None) => return Ok(false),
        Ok(Some(rec)) => (rec.op, rec.step),
        Err(e) => (
            format!("operation whose record can't be read ({e})"),
            String::new(),
        ),
    };
    let to = path(paths, id);
    if op == "realm.tombstone" && step == "cut_off" {
        eprintln!("admin: realm.tombstone of {id}: an earlier tombstone cut the realm off and is run again from there");
        return Ok(true);
    }
    if op == "realm.tombstone" {
        // An earlier tombstone of this live realm never reached its commit point: it is undone
        // as recovery would undo it, and a record it set aside stays aside for this one.
        let open = witness_intent_path(&paths.witness_dir(), id);
        nbm_journal::remove_intent(&paths.witness_dir(), id).map_err(|e| {
            NbmError::internal(
                format!("{}: {e}", open.display()),
                "Check the witness directory permissions; nothing was tombstoned.",
            )
        })?;
        eprintln!("admin: realm.tombstone of {id}: an earlier tombstone that never committed is undone and run again");
        return Ok(false);
    }
    if to.symlink_metadata().is_ok() {
        return Err(fail(
            &witness_intent_path(&paths.witness_dir(), id),
            &to,
            &std::io::ErrorKind::AlreadyExists.into(),
        ));
    }
    rename(paths, &witness_intent_path(&paths.witness_dir(), id), &to)?;
    eprintln!(
        "admin: realm.tombstone of {id}: its unfinished {op}, which nothing retries, is set aside until the tombstone commits"
    );
    Ok(false)
}

/// Puts a record moved aside back as the realm's intent, unless another intent is there.
/// Idempotent; a failure is logged, and the record stays aside under its name.
pub(crate) fn put_back(paths: &Paths, id: &RealmId) {
    let (from, to) = (
        path(paths, id),
        witness_intent_path(&paths.witness_dir(), id),
    );
    if from.symlink_metadata().is_err() || to.symlink_metadata().is_ok() {
        return;
    }
    match rename(paths, &from, &to) {
        Ok(()) => eprintln!(
            "admin: {id} was not tombstoned: its unfinished operation's record is back in place"
        ),
        Err(e) => eprintln!(
            "admin: {id}: the record set aside for a tombstone stays at {}: {}",
            from.display(),
            e.message
        ),
    }
}

/// At start-up: puts back every record left aside for a live realm with no intent beside it,
/// as a tombstone cut short between moving it aside and writing its own intent leaves it (or
/// between removing a refused or undone tombstone's intent and putting the record back). A
/// realm no longer live has nothing to put back: its clean-up removes the record.
pub(crate) fn put_back_left(paths: &Paths, live: &BTreeMap<RealmId, RealmEntry>) {
    for id in live.keys() {
        put_back(paths, id);
    }
}

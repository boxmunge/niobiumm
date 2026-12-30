//! Start-up crash recovery (spec §10 "Crash recovery", §4.3 crash safety). Before the socket
//! is served or any realm flushed, admin finishes every `witness/<realm_id>.intent`, so the
//! configuration, store, journal and witness agree again. The intent alone decides what
//! happened: recovery never compares revisions to guess.
//!
//! **Which way an intent goes.**
//! - An intent with lines rolls forward, in the spec's order: (1) write the target
//!   configuration if the file differs; (2) redo the signer steps; (3) make the journal end
//!   with exactly the recorded lines; (4) re-apply the store effects, set `journal_head` and
//!   delete the recorded staging rows in one transaction; (5) write the witness head;
//!   (6) remove the intent. An intent at `lines_built` rolls forward too: its configuration
//!   file may already be written, and nothing records that it wasn't, so discarding it could
//!   leave a configuration no journal line describes. Rolling forward an op whose reply was
//!   lost is what the control plane already assumes (spec §10).
//! - A rolled-forward `member.disable` or `member.reinvite` also ends, in the same store
//!   transaction and without journal lines, what the member gained between the crash and
//!   the roll-forward (see `sweep`). An open sweep intent an earlier version left (no
//!   lines) is finished the same way rather than discarded.
//! - An intent without lines stopped before its first visible effect and is discarded: the
//!   keys the signer made for it are deleted with `key.keep_only` and the kids of the
//!   configuration in force.
//! - `realm.create` without lines is decided by its commit point, `realm.created` in the
//!   instance journal. Present: the realm journal's first commit is run from the recorded
//!   target. Absent: `realm.drop`, then the configuration, store and witness files go.
//! - `restore.finalise` is left open, with or without lines: its checks read the whole
//!   store, so it waits for its next call (`ops::finalise::resume`), which resumes it, and
//!   the realm stays `awaiting_finalise` meanwhile. It is parked ([`Parked`]) as `Unresolved`.
//! - `realm.tombstone` is decided by the tombstone in the instance journal. Present: the
//!   clean-up and `realm.drop` are repeated. Absent: the intent is dropped, unless its step is
//!   `cut_off` (front may already have stopped serving the realm): then the realm is cut off
//!   again and the intent parked, so the realm stays offline until `realm.tombstone` runs
//!   again. The intent goes only after `realm.drop` succeeds, so a failed drop is retried at
//!   the next start.
//!
//! **Store effects.** The intent records no SQL, so recovery derives each op's effects from
//! the target configuration and the recorded admin lines, in idempotent forms:
//! `config_copy` is rewritten from the target; `role.purged` deletes that role's
//! assignments; a `client.secret_rotated` whose `details` carry `families_revoked` revokes
//! that client's families created up to the line, and a `realm.applied` whose `details` name
//! `clients_removed` revokes theirs (in an earlier version's intent, `family.revoked` revokes
//! that family); enrolments the op ended are voided again. A member op's lines redo its
//! member changes: `user.disabled` and `user.enabled` set the state, `user.disabled` and
//! `user.reinvited` clear the member's access and the sweep ends what they held, and
//! (in an earlier version's intent) `session.ended` ends that session with the op's reason
//! and `invite.voided` voids that invite. Rows the lines can't carry come from
//! the intent's `rows` (hashes only): `member.reinvite` deletes the passkeys it recorded (ids
//! only) and inserts its new bound invite. When its own store transaction never committed,
//! the new invite was never usable, so every passkey the member holds is deleted, including
//! one enrolled after the crash. The member is the user of the op's `user.reinvited` line.
//! The live reinvite deletes the passkeys after the lines, as recovery does, though the
//! effects commute. Line
//! effects take the line's own time. They run on every roll-forward, so a store head forged
//! by `front` can't make recovery skip a revocation. The audit record is the one
//! effect that isn't idempotent. The rule for it: the op's store transaction committed if the
//! intent's step is `store_committed`, or if the store's `journal_head` already equals the
//! head of the intent's last line (that head is set in the same transaction as the effects).
//! Only otherwise does recovery write a `system` audit record for the op.
//!
//! **Unfinished intents.** A recovery step that fails for an ordinary reason (the signer
//! unreachable, a full disk, a store that won't open) leaves the intent in place and logs an
//! error. The realm's state is derived as usual, health shows `intent_open`, and every
//! mutating op on the realm is refused with `conflict` until [`recover_realm`] (start-up, or
//! a later retry) finishes it. Only evidence of tampering puts a live realm in
//! `awaiting_finalise` (its `.gen` witness renamed, spec §4.3): a store behind its witness
//! head, or a journal whose tail differs from the recorded lines. Recovery never re-checks
//! an op's guards: an intent with lines replays its recorded effects, and one without is
//! discarded, so no guard can refuse a recovery. Admin still starts, and
//! other realms serve.
pub(crate) mod forward;
mod lifecycle;
mod sweep;

use crate::ctx::Ctx;
pub(crate) use crate::ops::commit_op::internal;
use crate::paths::Paths;
use crate::timefmt::rfc3339;
use nbm_journal::{read_intent, witness_gen_path, witness_intent_path, IntentRecord};
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::path::Path;

/// What recovery did with one intent.
#[derive(Debug)]
pub enum Outcome {
    RolledForward,
    Discarded,
    /// The intent is still open and will be retried; the error says why.
    Unresolved(NbmError),
    /// Recovery found evidence of tampering: the realm is now `awaiting_finalise`.
    Refused(NbmError),
}

/// Every intent found at start-up: the realm, the intent's op and what became of it.
#[derive(Debug, Default)]
pub struct RecoveryReport {
    pub recovered: Vec<(RealmId, String, Outcome)>,
}

/// Why a recovery step stopped.
pub(crate) enum Fail {
    /// Worth retrying: the intent stays and nothing else changes.
    Retry(NbmError),
    /// The files contradict the intent: the realm goes to `awaiting_finalise`.
    Tamper(NbmError),
    /// The op ended itself and removed its intent (`restore.finalise`: a failed migration, or a store put back under it).
    Ended(NbmError),
    /// Only the owner can clear the cause (`restore.finalise` whose configuration names a host
    /// another realm holds): the intent stays, and automatic recovery leaves it until the op
    /// is called again (see [`Parked`]).
    Parked(NbmError),
}

/// Realms whose interrupted operation waits for an explicit call ([`Fail::Parked`]), with
/// why, so the tick and recovery's retry don't redo its work every minute and reports can say
/// what it waits for. Kept for this process only: a start of admin tries each once.
#[derive(Debug, Default)]
pub struct Parked(std::sync::Mutex<std::collections::BTreeMap<RealmId, NbmError>>);

impl Parked {
    fn map(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeMap<RealmId, NbmError>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn park(&self, id: RealmId, why: NbmError) {
        self.map().insert(id, why);
    }

    pub(crate) fn unpark(&self, id: &RealmId) {
        self.map().remove(id);
    }

    #[must_use]
    pub fn is_parked(&self, id: &RealmId) -> bool {
        self.map().contains_key(id)
    }

    /// Why the realm's interrupted operation waits, while it is parked.
    #[must_use]
    pub(crate) fn why(&self, id: &RealmId) -> Option<NbmError> {
        self.map().get(id).cloned()
    }
}

impl Fail {
    pub(crate) fn into_error(self) -> NbmError {
        let (Fail::Retry(e) | Fail::Tamper(e) | Fail::Ended(e) | Fail::Parked(e)) = self;
        e
    }
}

impl From<NbmError> for Fail {
    fn from(e: NbmError) -> Self {
        Fail::Retry(e)
    }
}

impl From<nbm_journal::JournalError> for Fail {
    fn from(e: nbm_journal::JournalError) -> Self {
        Fail::Retry(e.into())
    }
}

impl From<nbm_store::StoreError> for Fail {
    fn from(e: nbm_store::StoreError) -> Self {
        Fail::Retry(e.into())
    }
}

/// Whether the witness directory could not be listed the last time it was tried.
static UNLISTABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The realms with an intent record, in `realm_id` order. A name that isn't a realm id is
/// logged and left alone: only root can put files in the witness directory. When the
/// directory can't be listed, each realm of `known` is looked for by name instead (search
/// permission is enough), so one unreadable record holds up only its own realm; a realm
/// whose record can't be looked for is listed too, and its recovery reports why.
pub(crate) fn open_intents(witness_dir: &Path, known: &[RealmId]) -> Vec<RealmId> {
    let listed = std::fs::read_dir(witness_dir).and_then(|entries| {
        let mut ids = Vec::new();
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".intent") else {
                continue;
            };
            match RealmId::parse(stem) {
                Ok(id) => ids.push(id),
                Err(_) => eprintln!(
                    "admin: {}/{name} is not a realm's intent record; ignored",
                    witness_dir.display()
                ),
            }
        }
        Ok(ids)
    });
    let mut ids = match listed {
        Ok(ids) => {
            if UNLISTABLE.swap(false, std::sync::atomic::Ordering::Relaxed) {
                eprintln!("admin: {} can be listed again", witness_dir.display());
            }
            ids
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            // Logged when it starts failing, not on every call while it does.
            if !UNLISTABLE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!(
                    "admin: {} can't be listed ({e}), so each realm's intent record is looked for by name; give admin read permission on it",
                    witness_dir.display()
                );
            }
            known
                .iter()
                .filter(|id| {
                    let found = std::fs::symlink_metadata(witness_intent_path(witness_dir, id));
                    !matches!(found, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                })
                .copied()
                .collect()
        }
    };
    ids.sort();
    ids
}

/// Finishes every interrupted operation. Runs at start-up, before the socket is served.
pub async fn recover_all(ctx: &Ctx) -> RecoveryReport {
    let (dir, known) = (ctx.paths.witness_dir(), ctx.realms.known());
    let ids = ctx.pool.run(move || open_intents(&dir, &known)).await;
    let mut report = RecoveryReport::default();
    for id in ids {
        if let Some((op, outcome)) = recover_realm(ctx, id).await {
            report.recovered.push((id, op, outcome));
        }
    }
    report
}

/// Finishes the realm's interrupted operation, if it has one, under the configuration lock
/// and the realm's lock. Safe to call again whenever an earlier attempt was `Unresolved`.
/// Returns the intent's op and the outcome; `None` when there was no intent.
///
/// A realm with no intent record takes neither lock, so the tick's call for every realm
/// never waits behind one realm's long flush while holding the configuration lock. An
/// intent written after this check is an op's own, finished under its locks, or is found
/// by the next call.
pub async fn recover_realm(ctx: &Ctx, id: RealmId) -> Option<(String, Outcome)> {
    // A realm set aside at start-up is not worked on again by this process, and a parked
    // operation waits for its explicit call.
    if ctx.starting.set_aside(&id).is_some() || ctx.parked.is_parked(&id) {
        return None;
    }
    let intent = witness_intent_path(&ctx.paths.witness_dir(), &id);
    match ctx
        .pool
        .run(move || std::fs::symlink_metadata(intent))
        .await
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        // Present, or unknown: `recover_one` reads it under the locks and reports any error.
        _ => {}
    }
    let _config = ctx.config_lock.lock().await;
    let _realm = ctx.locks.lock(&id).await;
    // Finishing a commit needs room for what is left of it (bounded by that one commit):
    // on a full filesystem the space reserve is released for it, as for an op.
    let paths = ctx.paths.clone();
    ctx.pool
        .run(move || crate::space::before_commit(&paths))
        .await;
    let (op, done) = recover_one(ctx, id).await?;
    let outcome = match done {
        Ok(o) => o,
        Err(Fail::Retry(e)) => {
            eprintln!(
                "admin: the interrupted {op} of {id} is not finished yet; its mutating ops are refused until a retry finishes it: {} ({})",
                e.message, e.fix
            );
            return Some((op, Outcome::Unresolved(e)));
        }
        Err(Fail::Tamper(e)) => {
            refuse(ctx, &id, &op, &e).await;
            return Some((op, Outcome::Refused(e)));
        }
        Err(Fail::Parked(e)) => {
            ctx.parked.park(id, e.clone());
            eprintln!(
                "admin: the interrupted {op} of {id} waits until it is called again: {} ({})",
                e.message, e.fix
            );
            return Some((op, Outcome::Unresolved(e)));
        }
        Err(Fail::Ended(e)) => {
            eprintln!(
                "admin: the interrupted {op} of {id} was ended: {} ({})",
                e.message, e.fix
            );
            Outcome::Discarded
        }
    };
    let (paths, realms, aside) = (ctx.paths.clone(), ctx.realms.all().0, ctx.starting.aside());
    ctx.pool
        .run(move || crate::registry::rebuild_logged(&paths, &realms, &aside))
        .await;
    Some((op, outcome))
}

async fn recover_one(ctx: &Ctx, id: RealmId) -> Option<(String, Result<Outcome, Fail>)> {
    let dir = ctx.paths.witness_dir();
    let rec: IntentRecord = match ctx.pool.run(move || read_intent(&dir, &id)).await {
        Ok(Some(rec)) => rec,
        Ok(None) => return None,
        Err(e) => return Some(("unknown".into(), Err(Fail::Retry(e.into())))),
    };
    let op = rec.op.clone();
    // Logged first, so a recovery that never finishes leaves the realm and op in the log.
    eprintln!(
        "admin: finishing the interrupted {op} of {id} (step {}, {} lines)",
        rec.step,
        rec.lines.len()
    );
    let (realms, too_new) = ctx.realms.all();
    let tombstoned = ctx.realms.tombstoned(&id);
    let (false, Some(tombstoned)) = (too_new, tombstoned) else {
        let e = crate::ctx::too_new("no intent can be finished");
        return Some((op, Err(Fail::Retry(e))));
    };
    let live = realms.contains_key(&id);
    let done = match (op.as_str(), rec.lines.is_empty()) {
        // Never `roll_forward` (its rollback guard) or `discard` (its keep_only).
        ("restore.finalise", _) if live => {
            let (p, now) = (ctx.paths.clone(), ctx.clock.now());
            match ctx.pool.run(move || crate::ops::finalise::end_if_rolled_back(&p, &id, now)).await {
                Ok(true) => Ok(Outcome::Discarded),
                Ok(false) => Err(Fail::Parked(finalise_waits())),
                Err(e) => Err(Fail::Retry(e)),
            }
        }
        ("realm.tombstone", _) => lifecycle::tombstone(ctx, id, tombstoned, &rec.step).await,
        ("realm.create", true) => lifecycle::create(ctx, id, rec, live).await,
        (_, false) if live => forward::roll_forward(ctx, id, rec).await,
        (o, true) if live && sweep::is_sweep(o) => sweep::resume(ctx, id, rec)
            .await
            .map(|()| Outcome::RolledForward),
        (_, true) if live => lifecycle::discard(ctx, id).await,
        _ => Err(Fail::Retry(internal(
            format!("{id} is not a live realm, yet it has an interrupted {op}"),
            "Inspect the realm's witness files; restore the realm or remove the intent record by hand.",
        ))),
    };
    Some((op, done))
}

/// Why an interrupted `restore.finalise` is not finished by admin itself.
fn finalise_waits() -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        Some("/args/realm".into()),
        "It is a restore.finalise, which resumes only when it is called again.",
        "Run restore.finalise again with the same arguments; it resumes where it stopped.",
    )
}

/// Logs the evidence and, for a live realm, takes it to `awaiting_finalise`.
async fn refuse(ctx: &Ctx, id: &RealmId, op: &str, e: &NbmError) {
    eprintln!(
        "admin: the interrupted {op} of {id} contradicts the realm's files; the realm goes to awaiting finalise: {} ({})",
        e.message, e.fix
    );
    if !ctx.realms.all().0.contains_key(id) {
        return;
    }
    let (paths, id, now) = (ctx.paths.clone(), *id, ctx.clock.now());
    if let Err(e) = ctx.pool.run(move || refuse_gen(&paths, &id, now)).await {
        eprintln!("admin: {id} could not be put in awaiting finalise: {e}");
    }
}

/// Renames `<realm_id>.gen` to `<realm_id>.gen.refused-<UTC stamp>` (spec §4.3): every
/// process then sees a missing witness, and only `restore.finalise` brings the realm back.
/// Returns whether a witness was there to rename (`false`: already refused).
pub(crate) fn refuse_gen(paths: &Paths, id: &RealmId, now: i64) -> Result<bool, NbmError> {
    let dir = paths.witness_dir();
    let from = witness_gen_path(&dir, id);
    let stamp = rfc3339(now)?.replace(['-', ':'], "");
    let to = from.with_file_name(format!("{id}.gen.refused-{stamp}"));
    let io = |p: &Path, e: std::io::Error| {
        internal(
            format!("{}: {e}", p.display()),
            "Check the witness directory permissions.",
        )
    };
    match std::fs::rename(&from, &to) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io(&from, e)),
    }
    std::fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io(&dir, e))?;
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A witness directory admin can search but not list (mode 0300 here): each known realm's
    /// record is looked for by name, so only the realms with one are listed.
    #[test]
    fn a_directory_that_cant_be_listed_is_searched_by_name() {
        let d = tempfile::tempdir().unwrap();
        let ids: Vec<RealmId> = ["01jf0000000000000000000001", "01jf0000000000000000000002"]
            .iter()
            .map(|s| RealmId::parse(&format!("rlm_{s}")).unwrap())
            .collect();
        std::fs::write(witness_intent_path(d.path(), &ids[1]), "{}").unwrap();
        assert_eq!(open_intents(d.path(), &ids), vec![ids[1]]);
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o300)).unwrap();
        let found = open_intents(d.path(), &ids);
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(found, vec![ids[1]]);
    }
}

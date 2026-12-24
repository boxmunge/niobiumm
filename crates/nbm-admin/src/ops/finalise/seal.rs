//! Finalise step 11: one sealing journal commit, then the new
//! generation; or, on a resume, the commit an intent with lines records, finished.
use super::{
    bad_intent, journal_changed, members, members_changed, remove_rec, seal_abandoned, state_of,
    store_changed, FinaliseState, ZERO_HEAD,
};
use crate::fault_point;
use crate::ops::commit_op::{entry, internal, write_config_copy};
use crate::paths::Paths;
use crate::recover::forward::{
    committed, reconcile, sq, target_config, witness_io, write_config_if_differs,
};
use crate::recover::Fail;
use nbm_journal::witness::read_head;
use nbm_journal::{
    commit, write_gen, write_head, CommitCtx, Event, IntentExtra, IntentRecord, JournalError,
    JournalFile, JournalLine, OpCommit,
};
use nbm_store::audit::{append, AuditEntry};
use nbm_store::witness::{head_to_value, hex32, parse_hex32};
use nbm_store::{meta, ClientKind, Head, RealmConfig, StoreError};
use nbm_types::{Clock, ErrorCode, NbmError, RealmId};
use rusqlite::Transaction;
use serde_json::{json, Value};

/// The member digest steps 6–7 left on the store (`members`), when recorded for this
/// finalise's epoch.
fn replayed_members(
    paths: &Paths,
    id: &RealmId,
    st: &FinaliseState,
) -> Result<Option<[u8; 32]>, NbmError> {
    let r = members::read(paths, id)?.replayed;
    Ok(r.filter(|(epoch, _)| *epoch == st.restore_epoch)
        .map(|(_, d)| d))
}

/// Whether the store under a seal is still the one this finalise bound.
#[derive(PartialEq, Eq)]
enum Bound {
    Yes,
    /// The store checks 1–3 passed and steps 6–7 reset, with other member rows than they left.
    MembersChanged,
    /// Another store (another generation or restore epoch), or no member digest recorded.
    Other,
}

impl Bound {
    /// The error that ends the finalise; `None` while bound.
    fn error(&self, slug: &str, other: fn(&str) -> NbmError) -> Option<NbmError> {
        match self {
            Bound::Yes => None,
            Bound::MembersChanged => Some(members_changed(slug)),
            Bound::Other => Some(other(slug)),
        }
    }
}

/// Whether this is still the store checks 1–3 passed and steps 6–7 reset, holding the member
/// rows they left (`left`; none recorded is never bound).
fn bound(
    tx: &Transaction,
    st: &FinaliseState,
    left: Option<&[u8; 32]>,
) -> Result<Bound, StoreError> {
    let m = meta::get(tx)?;
    if hex32(&m.data_generation) != st.store_generation || m.restore_epoch != Some(st.restore_epoch)
    {
        return Ok(Bound::Other);
    }
    match left {
        Some(d) if nbm_store::content::member_digest(tx)? == *d => Ok(Bound::Yes),
        Some(_) => Ok(Bound::MembersChanged),
        None => Ok(Bound::Other),
    }
}

/// The bound-store check before a resume appends or writes anything: unless the seal's store transaction
/// committed, the seal an intent records goes on only on the bound store; otherwise the
/// intent goes.
pub(super) fn check_bound(
    paths: &Paths,
    id: &RealmId,
    slug: &str,
    rec: &IntentRecord,
) -> Result<(), Fail> {
    let st = state_of(rec)?;
    let last = rec
        .lines
        .last()
        .map(JournalLine::head)
        .ok_or_else(|| bad_intent("lines"))?;
    // The sealing commit's frames may still be in the `-wal`, before the main file holds G′.
    super::own_frames::take_own_frames(paths, id, &st)?;
    let left = replayed_members(paths, id, &st)?;
    let store = crate::wal_verdict::open_checked(paths, id)?;
    let found = store.read_tx(|tx| {
        if committed(tx, last)? {
            return Ok(Bound::Yes);
        }
        bound(tx, &st, left.as_ref())
    })?;
    let Some(e) = found.error(slug, seal_abandoned) else {
        return Ok(());
    };
    remove_rec(paths, id)?;
    Err(Fail::Ended(e))
}

/// The store effects of sealing, behind the store check.
fn effects(
    tx: &Transaction,
    slug: &str,
    st: &FinaliseState,
    target: &RealmConfig,
    generation: [u8; 32],
    record: &AuditEntry,
    left: Option<&[u8; 32]>,
) -> Result<(), StoreError> {
    if let Some(e) = bound(tx, st, left)?.error(slug, store_changed) {
        return Err(StoreError::Refused(e));
    }
    tx.execute("DELETE FROM journal_outbox", [])
        .map_err(|e| sq(tx, e))?;
    write_config_copy(tx, target, record.at)?;
    meta::set_snapshot_identity(tx, generation, None)?;
    append(tx, record).map(drop)
}

/// Finishes the sealing commit an intent with lines records: the journal tail, the
/// configuration file, the store effects unless they committed, the witness head, `.gen` = G′
/// and the intent removed. The caller has redone the keys and rebuilds the registry.
///
/// # Errors
/// A differing journal tail (`Tamper`) or a store put back under the intent (`Ended`)
/// ends the finalise: the intent goes, and the next call starts from the checks.
pub(crate) fn finish_recorded(
    paths: &Paths,
    id: &RealmId,
    slug: &str,
    rec: &IntentRecord,
    now: i64,
) -> Result<(), Fail> {
    let st = state_of(rec)?;
    let target = target_config(id, rec)?.ok_or_else(|| bad_intent("target configuration"))?;
    let generation = parse_hex32(&st.generation).ok_or_else(|| bad_intent("generation"))?;
    let last = match reconcile(paths, id, rec) {
        Err(Fail::Tamper(e)) => {
            remove_rec(paths, id)?;
            return Err(Fail::Tamper(journal_changed(slug, &e.message)));
        }
        last => last?,
    };
    write_config_if_differs(paths, &target)?;
    let details = summary(&st, &target)?;
    let record = entry(&st.requester, id, now, "restore.finalised", details);
    let left = replayed_members(paths, id, &st)?;
    let mut store = crate::wal_verdict::open_checked(paths, id)?;
    let done = store.write_tx(|tx| {
        if committed(tx, last)? {
            return Ok(());
        }
        effects(tx, slug, &st, &target, generation, &record, left.as_ref())?;
        meta::set_journal_head(tx, last)
    });
    match done {
        Err(StoreError::Refused(e)) => {
            remove_rec(paths, id)?;
            // A digest difference keeps its own code; any other store is abandoned.
            let ended = if e.code == ErrorCode::SnapshotChanged {
                e
            } else {
                seal_abandoned(slug)
            };
            return Err(Fail::Ended(ended));
        }
        done => done?,
    }
    store.checkpoint_truncate()?;
    let dir = paths.witness_dir();
    write_head(&dir, id, last).map_err(|e| witness_io(&dir, &e))?;
    write_gen(&dir, id, generation).map_err(|e| witness_io(&dir, &e))?;
    crate::unflushed::clear(paths, id)?;
    Ok(remove_rec(paths, id)?)
}

/// The sealing commit (finalise flag set: it commits onto the restored store, reads no
/// staged rows and leaves the intent at `witness_written`), then `.gen` = G′.
///
/// # Errors
/// A journal that no longer extends the witness head the anchor wrote (replaced or cut
/// since the checks) ends the finalise (`Tamper`, as `bound` does before `anchored`).
/// Anything else the commit refuses, or a `.gen` that can't be written, is `Retry`: the
/// intent stays.
pub(crate) fn seal(
    paths: &Paths,
    clock: &dyn Clock,
    id: &RealmId,
    slug: &str,
    rec: &IntentRecord,
    st: &FinaliseState,
    target: &RealmConfig,
) -> Result<Head, Fail> {
    fault_point!("finalise.sealing");
    let generation = parse_hex32(&st.generation).ok_or_else(|| bad_intent("generation"))?;
    let snapshot_head = st.start.clone().unwrap_or_else(|| head_to_value(ZERO_HEAD));
    let mut lines = rejected_lines(st);
    let applied = json!({"revision": target.realm.revision, "config": target.journal_view()?});
    let skeleton = st.configuration.as_deref() == Some(super::replay::REQUIRES_APPLY);
    let marker = skeleton.then(|| json!({"configuration": super::replay::REQUIRES_APPLY}));
    lines.push((Event::RealmApplied, applied, marker.unwrap_or(json!({}))));
    let done = json!({"restore_epoch": st.restore_epoch, "snapshot_head": snapshot_head});
    lines.push((Event::RestoreFinalised, done, json!({})));
    let now = clock.now();
    let record = entry(
        &st.requester,
        id,
        now,
        "restore.finalised",
        summary(st, target)?,
    );
    let left = replayed_members(paths, id, st)?;
    let effects =
        |tx: &Transaction| effects(tx, slug, st, target, generation, &record, left.as_ref());
    let write_file = || write_config_if_differs(paths, target);
    let as_value = |v: Result<Value, serde_json::Error>| {
        v.map_err(|e| internal(format!("finalise state: {e}"), "Report this as a bug."))
    };
    let op = OpCommit {
        name: "restore.finalise",
        store_effects: &effects,
        admin_lines: lines,
        intent_extra: IntentExtra {
            args_redacted: rec.args_redacted.clone(),
            target_config: Some(as_value(serde_json::to_value(target))?),
            kids: rec.kids.clone(),
            rows: Some(as_value(serde_json::to_value(st))?),
        },
        after_intent: Some(&write_file),
        finalise: true,
        lines_from_effects: None,
    };
    let mut journal = JournalFile::open(&paths.realm_journal(id))?;
    let witness_dir = paths.witness_dir();
    if let Some(w) = read_head(&witness_dir, id)?.filter(|w| *w != journal.head()) {
        match JournalFile::verify_against_witness(journal.path(), w) {
            Err(JournalError::BehindWitness { .. } | JournalError::WitnessMismatch { .. }) => {
                remove_rec(paths, id)?;
                let detail = "it no longer extends the head restore.finalise checked.";
                return Err(Fail::Tamper(journal_changed(slug, detail)));
            }
            r => drop(r?),
        }
    }
    let mut store = crate::wal_verdict::open_checked(paths, id)?;
    let mut ctx = CommitCtx {
        journal: &mut journal,
        realm_id: id,
        witness_dir: &witness_dir,
        clock,
        actor: st.requester.journal_actor(),
    };
    let head = match commit(&mut ctx, &mut store, Some(op)) {
        Ok(head) => head,
        Err(e) => {
            // Rows changed under the seal end it: its intent goes, as the contract says.
            if e.code == ErrorCode::SnapshotChanged {
                remove_rec(paths, id)?;
                return Err(Fail::Ended(e));
            }
            return Err(Fail::Retry(e));
        }
    };
    fault_point!("finalise.sealed");
    // The main file must hold G′ before the witness does (`nbm_store::wal_guard`).
    store.checkpoint_truncate()?;
    write_gen(&witness_dir, id, generation).map_err(|e| witness_io(&witness_dir, &e))?;
    // The store that may have held unjournaled rows is gone, and the operator accepted it.
    crate::unflushed::clear(paths, id)?;
    fault_point!("finalise.gen_written");
    Ok(head)
}

/// Most seqs one `journal.rejected` line lists, so every line stays far below the journal's
/// line limit however many entries a cut rejects.
pub(super) const REJECTED_PER_LINE: usize = 4096;

/// With a cut the walk applied, the `journal.rejected` lines: always at least one, so the cut itself is on
/// record even when it rejected nothing, each listing at most [`REJECTED_PER_LINE`] seqs and
/// all of them at most `REJECTED_RECORDED`. Every later replay unions the lists and skips
/// what each line's window covers, so splitting them changes nothing a reader sees.
pub(super) fn rejected_lines(st: &FinaliseState) -> Vec<(Event, Value, Value)> {
    // A cut is on record only where the walk applied it: with an unknown start nothing was
    // walked (checks 1–3 refuse that pairing; an intent written before they did may hold it).
    let Some(until) = st.until.filter(|_| st.start.is_some()) else {
        return Vec::new();
    };
    let line = |chunk: &[u64]| {
        let subject = json!({"after_seq": until, "rejected": chunk});
        (Event::JournalRejected, subject, json!({}))
    };
    // An intent an earlier release wrote may list more; the window covers every one.
    let listed = st
        .rejected
        .get(..super::replay::REJECTED_RECORDED)
        .unwrap_or(&st.rejected);
    if listed.is_empty() {
        return vec![line(&[])];
    }
    listed.chunks(REJECTED_PER_LINE).map(line).collect()
}

/// The result's counts and kinds; also the audit record's details.
pub(super) fn summary(st: &FinaliseState, target: &RealmConfig) -> Result<Value, NbmError> {
    let (Some(c), Some(ended), Some(retired), Some(configuration)) = (
        st.counts.as_ref(),
        st.sessions_ended,
        st.keys_retired,
        st.configuration.as_ref(),
    ) else {
        return Err(bad_intent("counts"));
    };
    let apps = target.clients.iter().filter(|c| c.kind == ClientKind::App);
    Ok(json!({
        "journal": st.mode.as_str(),
        "configuration": configuration,
        "revision": target.realm.revision,
        "journal_entries_replayed": c.replayed,
        "journal_entries_skipped": c.skipped,
        "journal_entries_rejected": c.rejected,
        "users_disabled_by_replay": c.users_disabled,
        "passkeys_removed_by_replay": c.passkeys_removed,
        "clients_removed_by_replay": c.clients_removed,
        "users_joined_after_snapshot": c.users_joined,
        "passkeys_added_after_snapshot": c.passkeys_added,
        "sessions_ended": ended,
        "secrets_invalidated": apps.count(),
        "keys_retired": retired,
    }))
}

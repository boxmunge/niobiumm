//! The store-pool half of `export.snapshot` ([`super::export_snapshot`]): the flush ahead of
//! the copy, the copy itself, its digests, `snapshot.taken` and publishing.
use super::export_snapshot::{conflict, store_err, Job, SNAPSHOT_OP};
use crate::export_file::{digest, not_taken, publish, Staged};
use crate::fault_point;
use nbm_journal::read_gen;
use nbm_journal::{
    commit_while, flush_while, Actor, CommitCtx, Event, IntentExtra, JournalFile, OpCommit,
    ZERO_HASH,
};
use nbm_store::snapshot::{refuse_past_cap, write_snapshot_with, CopyHooks, SnapshotCopy};
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::{meta, Head, StoreError};
use nbm_types::{ErrorCode, NbmError};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Instant;
use tokio::sync::OwnedMutexGuard;

type Guard = OwnedMutexGuard<()>;

/// A copy of a ready realm, digested, waiting for `snapshot.taken`.
pub(super) struct Copied {
    head: Head,
    /// The store's generation as copied: a store replaced meanwhile is not attested.
    generation: [u8; 32],
    copy: SnapshotCopy,
    content: [u8; 32],
    sha256: [u8; 32],
    bytes: u64,
    /// When the copy began.
    since: Instant,
}

/// A published copy.
pub(super) struct Made {
    pub head: Head,
    pub taken: Option<u64>,
    pub copy: SnapshotCopy,
    pub sha256: [u8; 32],
    pub bytes: u64,
}

fn internal(what: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, what, "")
}

#[cfg(feature = "test-hooks")]
fn pause_steps(j: &Job) {
    nbm_store::snapshot::pause_steps_on_this_thread(j.step_pause);
}

#[cfg(not(feature = "test-hooks"))]
fn pause_steps(_: &Job) {}

/// Flushes, then copies from one read transaction of the store. The realm's lock and the
/// journal are let go as soon as that transaction holds the store it copies, so nothing
/// else waits for the copy; the copy is then digested.
pub(super) fn ready_copy(j: &Job, realm: Guard, staged: &Staged) -> Result<Copied, NbmError> {
    pause_steps(j);
    let witness = j.paths.witness_dir();
    let mut store = j
        .within(|| crate::wal_verdict::open_checked(&j.paths, &j.id).map_err(store_err(&j.slug)))
        .map_err(|e| j.late(e, "its store did not open in time"))?;
    let generation = store
        .read_tx(|tx| Ok(meta::get(tx)?.data_generation))
        .map_err(store_err(&j.slug))?;
    let mut journal = JournalFile::open(&j.paths.realm_journal(&j.id))?;
    let head = flush_ahead(j, &mut ctx_of(j, &witness, &mut journal), &mut store)?;
    let since = Instant::now();
    let copy = {
        let mut held = Some((realm, journal));
        let mut let_go = || drop(held.take());
        copy_store(j, &store, Some(head), &mut let_go, since)?
    };
    drop(store);
    let content = j
        .within(|| nbm_store::content::file_member_digest(&staged.tmp).map_err(store_err(&j.slug)))
        .map_err(|e| j.bound(e, copy.bytes, copy.bytes, since))?;
    let (sha256, bytes) = hash(j, &staged.tmp, copy.bytes, since)?;
    Ok(Copied {
        head,
        generation,
        copy,
        content,
        sha256,
        bytes,
        since,
    })
}

/// The copy within the deadline, letting `on_fixed` run once its store is fixed.
fn copy_store(
    j: &Job,
    store: &nbm_store::Store,
    attested: Option<Head>,
    on_fixed: &mut dyn FnMut(),
    since: Instant,
) -> Result<SnapshotCopy, NbmError> {
    let stop = || j.stopping();
    let mut hooks = CopyHooks {
        on_fixed: Some(on_fixed),
        stop: Some(&stop),
        ..CopyHooks::default()
    };
    let made = j.within(|| {
        write_snapshot_with(store, &j.tmp, j.generation, attested, &mut hooks)
            .map_err(store_err(&j.slug))
    });
    let p = hooks.progress;
    made.map_err(|e| j.bound(e, p.bytes(), p.copied_bytes(), since))
}

/// The copy's SHA-256 and size, read while time is left.
fn hash(j: &Job, tmp: &Path, size: u64, since: Instant) -> Result<([u8; 32], u64), NbmError> {
    match digest(tmp, &|| j.may_go_on())? {
        Some(d) => Ok(d),
        None => Err(j.bound(internal("the copy's digest stopped"), size, size, since)),
    }
}

/// Journals the rows staged ahead of the copy as the flusher does: only while free space for
/// the journal stays at or above the flush stop. It runs within no budget, so a commit is
/// never stopped after its append; the deadline and a stop are asked between commits. Rows
/// left staged refuse the op.
fn flush_ahead(
    j: &Job,
    c: &mut CommitCtx<'_>,
    store: &mut nbm_store::Store,
) -> Result<Head, NbmError> {
    let room = || crate::space::before_flush(&j.paths);
    let staged = store
        .read_tx(|tx| nbm_store::outbox::at_least(tx, 1))
        .map_err(store_err(&j.slug))?;
    if staged && !room() {
        return Err(no_room(&j.slug));
    }
    let drained = flush_while(c, store, false, &mut || j.may_go_on() && room())?;
    if !drained.stopped {
        return Ok(drained.head);
    }
    if !j.may_go_on() {
        let why = "the events staged ahead of the copy were not journaled in time";
        return Err(j.late(internal(why), why));
    }
    Err(no_room(&j.slug))
}

/// Journals `snapshot.taken` for the copy and publishes it; the caller holds the realm's
/// lock again and found the realm still ready. The commit runs within no budget; the rows
/// staged ahead of it are journaled only while free space stays at or above the space
/// reserve's size, time is left and admin is not stopping, asked before each batch.
pub(super) fn commit_taken(j: &Job, c: Copied, staged: &Staged) -> Result<Made, NbmError> {
    let size = c.copy.bytes;
    fault_point!("export_snapshot.copied");
    let mut store = j
        .within(|| crate::wal_verdict::open_checked(&j.paths, &j.id).map_err(store_err(&j.slug)))
        .map_err(|e| j.bound(e, size, size, c.since))?;
    let generation = store
        .read_tx(|tx| Ok(meta::get(tx)?.data_generation))
        .map_err(store_err(&j.slug))?;
    if generation != c.generation {
        return Err(j.settling("the realm's store was replaced while it was copied"));
    }
    not_taken(staged)?;
    let witness = j.paths.witness_dir();
    let mut journal = JournalFile::open(&j.paths.realm_journal(&j.id))?;
    if journal.head().seq < c.head.seq {
        return Err(j.settling("the realm's journal was replaced while its store was copied"));
    }
    let mut cc = ctx_of(j, &witness, &mut journal);
    let subject = json!({
        "generation_sha256": hex32(&Sha256::digest(j.generation).into()),
        "head": head_to_value(c.head),
    });
    let op = OpCommit {
        name: SNAPSHOT_OP,
        store_effects: &|_| Ok(()),
        admin_lines: vec![(
            Event::SnapshotTaken,
            subject,
            json!({"content": super::finalise::content_detail(&c.content)}),
        )],
        intent_extra: IntentExtra {
            args_redacted: j.args.clone(),
            ..IntentExtra::default()
        },
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    let ahead = crate::space::op_drain_may_go_on(&j.paths);
    crate::space::before_commit(&j.paths);
    // `snapshot.taken` is the commit's last line.
    let taken = commit_while(&mut cc, &mut store, op, &mut || {
        ahead && j.may_go_on() && crate::space::op_drain_may_go_on(&j.paths)
    })?;
    if taken.stopped {
        if !j.may_go_on() {
            let e = internal("the rows staged ahead of snapshot.taken were not journaled in time");
            return Err(j.bound(e, size, size, c.since));
        }
        return Err(no_room(&j.slug));
    }
    publish(staged)?;
    Ok(Made {
        head: c.head,
        taken: Some(taken.head.seq),
        copy: c.copy,
        sha256: c.sha256,
        bytes: c.bytes,
    })
}

fn no_room(slug: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        None,
        format!(
            "Events staged in realm {slug} wait to be journaled ahead of the copy, and the journal filesystem is too full to take them; nothing was exported."
        ),
        "Free space on the journal volume, then retry; the flush journals the waiting events once there is room.",
    )
}

fn ctx_of<'a>(j: &'a Job, witness_dir: &'a Path, journal: &'a mut JournalFile) -> CommitCtx<'a> {
    CommitCtx {
        journal,
        realm_id: &j.id,
        witness_dir,
        clock: &*j.clock,
        actor: Actor::Socket(&j.actor),
    }
}

/// The copy of a realm awaiting finalise: no flush, no journal line, nothing attested. Only
/// for a store that was put back: one that still carries the witness's generation reads
/// as awaiting finalise for another reason (a journal head the witness never recorded, a
/// store that could not be read), and a copy of it is refused rather than left unattested.
/// A store past the cap is refused before anything converts it; the realm's lock goes once
/// the copy's store is fixed.
pub(super) fn awaiting_copy(j: &Job, realm: Guard, staged: &Staged) -> Result<Made, NbmError> {
    pause_steps(j);
    let since = Instant::now();
    let path = j.paths.store(&j.id);
    if !path.exists() {
        return Err(conflict(
            format!("Realm {} has no store to back up.", j.slug),
            "Put back a snapshot and run restore.finalise first.",
        ));
    }
    let to_nbm = store_err(&j.slug);
    let size = j
        .within(|| before_conversion(j, &path))
        .map_err(|e| j.bound(e, 0, 0, since))?;
    j.within(|| crate::to_wal::ensure_wal(&j.paths, &j.id, &to_nbm).map(drop))
        .map_err(|e| j.bound(e, size, 0, since))?;
    let store = j
        .within(|| crate::wal_verdict::open_checked(&j.paths, &j.id).map_err(&to_nbm))
        .map_err(|e| j.bound(e, size, 0, since))?;
    let witness = read_gen(&j.paths.witness_dir(), &j.id).ok().flatten();
    if let Ok(gen) = store.read_tx(|tx| Ok(meta::get(tx)?.data_generation)) {
        refuse_witnessed(j, witness, gen)?;
    }
    let copy = {
        let mut held = Some(realm);
        let mut let_go = || drop(held.take());
        copy_store(j, &store, None, &mut let_go, since)?
    };
    drop(store);
    let (sha256, bytes) = hash(j, &staged.tmp, copy.bytes, since)?;
    publish(staged)?;
    Ok(Made {
        head: Head {
            seq: 0,
            hash: ZERO_HASH,
        },
        taken: None,
        copy,
        sha256,
        bytes,
    })
}

/// The checks before a put-back store is put in WAL mode; the store's size when it is not
/// in WAL mode (0 when it is).
fn before_conversion(j: &Job, path: &Path) -> Result<u64, NbmError> {
    let to_nbm = store_err(&j.slug);
    // Nothing reads the store, or anything beside it, until its -wal is found to be its own.
    crate::wal_verdict::own_wal(&j.paths, &j.id, true).map_err(|e| match e {
        StoreError::Tampered(m) => conflict(
            format!("The put-back store of {} can't be copied: {m}.", j.slug),
            "Put the snapshot back as contract §9.2 step 3 describes, then run restore.finalise.",
        ),
        other => to_nbm(other),
    })?;
    let witness = read_gen(&j.paths.witness_dir(), &j.id).ok().flatten();
    // Refused before anything changes the store: a store not in WAL mode is read as it is.
    if let Some(m) = nbm_store::to_wal::meta_unless_wal(path, &j.id).map_err(&to_nbm)? {
        refuse_witnessed(j, witness, m.data_generation)?;
    }
    let Some(bytes) = nbm_store::to_wal::bytes_unless_wal(path).map_err(&to_nbm)? else {
        return Ok(0);
    };
    refuse_past_cap(path, bytes).map_err(&to_nbm)?;
    Ok(bytes)
}

/// Refuses a copy of a store that carries the witness generation (see [`awaiting_copy`]).
fn refuse_witnessed(j: &Job, witness: Option<[u8; 32]>, gen: [u8; 32]) -> Result<(), NbmError> {
    if witness != Some(gen) {
        return Ok(());
    }
    eprintln!(
        "admin: export.snapshot of {}: the store carries the witness generation but reads as awaiting finalise; no copy was made",
        j.slug
    );
    Err(NbmError::new(
        ErrorCode::RealmNotReady,
        Some("/args/realm".into()),
        format!("Realm {} reads as awaiting finalise although its store was not put back, so a backup of it would attest nothing.", j.slug),
        "Check health and admin's log for this realm; take the backup once it is ready, or restore a snapshot and run restore.finalise.",
    ))
}

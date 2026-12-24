//! `export.snapshot` (contract §6.17, spec §10): a self-contained copy of a realm's store
//! with a fresh data generation, published without ever overwriting a file.
//!
//! In `ready` the copy attests the head admin's own journal commit returned: the
//! staged events are flushed first, the copy is taken under the same journal lock,
//! and `snapshot.taken` records the generation and that head; its seq is the copy's
//! `taken_seq`. In `awaiting_finalise` the copy attests nothing and nothing is journaled;
//! that is only for a store that really was put back (its generation is not the witness's).
use super::apply::{not_ready, refuse_state};
use super::read::resolve;
use super::realm_op::{intent_conflict, no_open_intent};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::export_file::{digest, discard, not_taken, publish, stage, Staged};
use crate::fault_point;
use crate::flush::{precheck, Flush};
use crate::paths::Paths;
use crate::secret::random_bytes;
use crate::state::RealmState;
use crate::timefmt::{rfc3339, stamp};
use nbm_journal::read_gen;
use nbm_journal::{
    commit_while, flush_while, Actor, CommitCtx, Event, IntentExtra, JournalFile, OpCommit,
    ZERO_HASH,
};
use nbm_store::snapshot::{write_snapshot, SnapshotCopy};
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::{meta, Head, StoreError};
use nbm_types::{Clock, ErrorCode, NbmError, RealmId, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The intent op of the `snapshot.taken` commit.
pub(crate) const SNAPSHOT_OP: &str = "export.snapshot";

/// How long after the request arrives the store's copy must have finished, waits for the
/// realm lock and a store thread included; past it the op answers `store_settling`. What
/// follows (the copy's digests, `snapshot.taken`, publishing) reads a file written within
/// it, so the answer comes well before the control plane's 45-second timeout.
pub(crate) const COPY_DEADLINE: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
}

pub(super) fn conflict(message: String, fix: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        Some("/args/realm".into()),
        message,
        fix,
    )
}

/// The store failed its defensive open, schema check or the copy's verification.
pub(super) fn integrity(slug: &str) -> NbmError {
    conflict(
        format!("The store of realm {slug} failed its integrity check, so it can't be exported."),
        "Restore the realm from an earlier snapshot and run restore.finalise.",
    )
}

/// Maps a store error, treating a tampered or symlinked store as [`integrity`].
pub(super) fn store_err(slug: &str) -> impl Fn(StoreError) -> NbmError + '_ {
    move |e| match e {
        StoreError::Tampered(_) | StoreError::SymlinkedPath(_) => integrity(slug),
        other => other.into(),
    }
}

/// What the copy closure needs, owned so it can move to the store pool.
struct Job {
    paths: Paths,
    slug: String,
    id: RealmId,
    tmp: std::path::PathBuf,
    generation: [u8; 32],
    clock: Arc<dyn Clock + Send + Sync>,
    actor: String,
    args: Value,
    /// When the request arrived ([`COPY_DEADLINE`]).
    started: Instant,
}

impl Job {
    /// Runs `f` within what is left of [`COPY_DEADLINE`]. A failure once it has passed
    /// (a statement or copy step stopped by the budget) answers `store_settling`.
    fn by_deadline<T>(&self, f: impl FnOnce() -> Result<T, NbmError>) -> Result<T, NbmError> {
        let left = COPY_DEADLINE.saturating_sub(self.started.elapsed());
        let out = if left.is_zero() {
            Err(NbmError::new(
                ErrorCode::Internal,
                None,
                "no time was left",
                "",
            ))
        } else {
            nbm_store::within(left, f)
        };
        out.map_err(|e| {
            if e.code != ErrorCode::Internal || self.started.elapsed() < COPY_DEADLINE {
                return e;
            }
            eprintln!(
                "admin: export.snapshot of {}: stopped at its deadline: {}",
                self.slug, e.message
            );
            NbmError::new(
                ErrorCode::StoreSettling,
                Some("/args/realm".into()),
                format!(
                    "The copy of realm {}'s store did not finish within {} seconds of the request, so nothing was kept.",
                    self.slug,
                    COPY_DEADLINE.as_secs()
                ),
                "Retry export.snapshot up to 3 times, 10 seconds apart. If it is still refused, tell the owner: the realm's store is being written heavily, or the data disk is slow.",
            )
        })
    }
}

pub async fn export_snapshot(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let started = Instant::now();
    let a: Args = parse_args(&req.args)?;
    let slug = a.realm.as_str();
    let (id, _, too_new) = resolve(ctx, &a.realm)?;
    if too_new {
        return Err(not_ready("journal_too_new"));
    }
    let _realm = ctx.locks.lock(&id).await;
    no_open_intent(&ctx.paths, &id, slug)?;
    let now = ctx.clock.now();
    let taken_at = rfc3339(now)?;
    let staged = stage(
        &ctx.paths.export_dir(),
        &format!("{id}-{}.sqlite", stamp(now)?),
    );
    not_taken(&staged)?;
    let file = staged.name.clone();
    let job = Job {
        paths: ctx.paths.clone(),
        slug: slug.to_owned(),
        id,
        tmp: staged.tmp.clone(),
        generation: random_bytes::<32>()?,
        clock: Arc::clone(&ctx.clock),
        actor: req.actor.clone(),
        args: req.args.clone(),
        started,
    };
    let copied = match precheck(ctx, id).await? {
        None => Ok(ctx.pool.run(move || ready_copy(&job)).await),
        Some(Flush::NotReady(RealmState::AwaitingFinalise)) => {
            Ok(ctx.pool.run(move || awaiting_copy(&job)).await)
        }
        Some(Flush::NotReady(state)) => Err(refuse_state(state)),
        Some(Flush::Refused) => Err(integrity(slug)),
        Some(Flush::IntentOpen) => Err(intent_conflict(slug)),
        Some(Flush::Done | Flush::SpaceLow | Flush::SetAside) => Err(NbmError::new(
            ErrorCode::Internal,
            None,
            "The flush check reported a flush it does not run.",
            "Report this; nothing was exported.",
        )),
    }?;
    let (head, taken, copy) = match copied {
        Ok(done) => done,
        Err(e) => {
            ctx.pool.run(move || discard(&staged)).await;
            return Err(e);
        }
    };
    let (sha256, bytes) = ctx.pool.run(move || finish(&staged)).await?;
    if taken.is_none() {
        eprintln!("admin: export.snapshot of {slug}: {file} attests no journal head (the realm is awaiting finalise)");
    }
    let mut out = json!({
        "file": file,
        "bytes": bytes,
        "sha256": hex32(&sha256),
        "realm_id": id,
        "realm": slug,
        "store_schema": copy.store_schema,
        "journal_head": head_to_value(head),
        "taken_at": taken_at,
    });
    if let (Some(t), Some(o)) = (taken, out.as_object_mut()) {
        o.insert("taken_seq".into(), t.into());
    }
    Ok(out)
}

type Copied = (Head, Option<u64>, SnapshotCopy);

/// Flushes, copies and journals `snapshot.taken`, all on one locked journal file. The open,
/// flush and copy run by [`COPY_DEADLINE`]. The flush is a plain one: it never releases the
/// space reserve; only `snapshot.taken`'s own commit may.
fn ready_copy(j: &Job) -> Result<Copied, NbmError> {
    let witness = j.paths.witness_dir();
    let (mut store, mut journal, head, copy) = j.by_deadline(|| {
        let mut store =
            crate::wal_verdict::open_checked(&j.paths, &j.id).map_err(store_err(&j.slug))?;
        let mut journal = JournalFile::open(&j.paths.realm_journal(&j.id))?;
        let head = flush_ahead(j, &mut ctx_of(j, &witness, &mut journal), &mut store)?;
        let copy =
            write_snapshot(&store, &j.tmp, j.generation, Some(head)).map_err(store_err(&j.slug))?;
        Ok((store, journal, head, copy))
    })?;
    let mut c = ctx_of(j, &witness, &mut journal);
    fault_point!("export_snapshot.copied");
    // What the copy holds, so finalise places only this copy by the entry (`content`).
    let content = nbm_store::content::file_member_digest(&j.tmp).map_err(store_err(&j.slug))?;
    let subject = json!({
        "generation_sha256": hex32(&Sha256::digest(j.generation).into()),
        "head": head_to_value(head),
    });
    let op = OpCommit {
        name: SNAPSHOT_OP,
        store_effects: &|_| Ok(()),
        admin_lines: vec![(
            Event::SnapshotTaken,
            subject,
            json!({"content": super::finalise::content_detail(&content)}),
        )],
        intent_extra: IntentExtra {
            args_redacted: j.args.clone(),
            ..IntentExtra::default()
        },
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    // Rows staged since the flush go ahead of it, past one batch only while there is room.
    let ahead = crate::space::op_drain_may_go_on(&j.paths);
    crate::space::before_commit(&j.paths);
    // `snapshot.taken` is the commit's last line.
    let taken = commit_while(&mut c, &mut store, op, &mut || ahead)?;
    if taken.stopped {
        return Err(no_room(&j.slug));
    }
    Ok((head, Some(taken.head.seq), copy))
}

/// Journals the rows staged ahead of the copy as the flusher does: only while free space for
/// the journal stays at or above the flush stop. Rows left staged refuse the op.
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
    let drained = flush_while(c, store, false, &mut || room())?;
    if drained.stopped {
        return Err(no_room(&j.slug));
    }
    Ok(drained.head)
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
fn awaiting_copy(j: &Job) -> Result<Copied, NbmError> {
    let path = j.paths.store(&j.id);
    if !path.exists() {
        return Err(conflict(
            format!("Realm {} has no store to back up.", j.slug),
            "Put back a snapshot and run restore.finalise first.",
        ));
    }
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
    let unconverted = nbm_store::to_wal::meta_unless_wal(&path, &j.id).map_err(&to_nbm)?;
    if let Some(m) = unconverted {
        refuse_witnessed(j, witness, m.data_generation)?;
    }
    crate::to_wal::ensure_wal(&j.paths, &j.id, &to_nbm)?;
    let store = crate::wal_verdict::open_checked(&j.paths, &j.id).map_err(&to_nbm)?;
    if let Ok(gen) = store.read_tx(|tx| Ok(meta::get(tx)?.data_generation)) {
        refuse_witnessed(j, witness, gen)?;
    }
    let copy =
        j.by_deadline(|| write_snapshot(&store, &j.tmp, j.generation, None).map_err(&to_nbm))?;
    let nothing = Head {
        seq: 0,
        hash: ZERO_HASH,
    };
    Ok((nothing, None, copy))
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

/// Hashes and publishes the copy; the temp file is removed on every outcome. A sync
/// failure after the link leaves the file published, and its message says so.
fn finish(s: &Staged) -> Result<([u8; 32], u64), NbmError> {
    let digested = digest(&s.tmp);
    if digested.is_err() {
        discard(s);
    }
    let d = digested?;
    publish(s)?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    use super::*;

    /// A store not in WAL mode that carries the witness generation is refused before it is
    /// put in WAL mode: the file stays as it was.
    #[test]
    fn a_witnessed_store_not_in_wal_mode_is_refused_unchanged() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::new(std::fs::canonicalize(d.path()).unwrap());
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let private = tempfile::tempdir_in(d.path()).unwrap();
        let built = std::fs::canonicalize(private.path())
            .unwrap()
            .join("s.sqlite");
        nbm_store::create_store(&built, &id, [7; 32]).unwrap();
        std::fs::create_dir_all(paths.stores_dir()).unwrap();
        std::fs::rename(&built, paths.store(&id)).unwrap();
        nbm_testkit::seed::to_delete_mode(&paths.store(&id));
        std::fs::create_dir_all(paths.witness_dir()).unwrap();
        nbm_store::witness::write_gen(&paths.witness_dir(), &id, [7; 32]).unwrap();
        let before = std::fs::read(paths.store(&id)).unwrap();
        let job = Job {
            tmp: d.path().join("tmp.sqlite"),
            paths: paths.clone(),
            slug: "shop".into(),
            id,
            generation: [1; 32],
            clock: Arc::new(nbm_types::SystemClock),
            actor: "test".into(),
            args: json!({}),
            started: Instant::now(),
        };
        let e = awaiting_copy(&job).err().unwrap();
        assert_eq!(e.code, ErrorCode::RealmNotReady, "{}", e.message);
        assert_eq!(std::fs::read(paths.store(&id)).unwrap(), before);
    }

    /// Work that starts or fails after the copy's deadline answers `store_settling`, and an
    /// answer of its own before it is kept.
    #[test]
    fn work_past_the_copy_deadline_answers_store_settling() {
        let d = tempfile::tempdir().unwrap();
        let late = Instant::now()
            .checked_sub(COPY_DEADLINE + Duration::from_secs(1))
            .unwrap();
        let job = |started| Job {
            tmp: d.path().join("tmp.sqlite"),
            paths: Paths::new(d.path().to_path_buf()),
            slug: "shop".into(),
            id: RealmId::parse("rlm_01jf0000000000000000000000").unwrap(),
            generation: [1; 32],
            clock: Arc::new(nbm_types::SystemClock),
            actor: "test".into(),
            args: json!({}),
            started,
        };
        let e = job(late).by_deadline(|| Ok(())).unwrap_err();
        assert_eq!(e.code, ErrorCode::StoreSettling);
        assert_eq!(e.field.as_deref(), Some("/args/realm"));
        let e = job(Instant::now())
            .by_deadline::<()>(|| Err(conflict("c".into(), "f")))
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Conflict);
    }
}

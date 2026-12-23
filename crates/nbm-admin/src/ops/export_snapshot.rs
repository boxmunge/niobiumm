//! `export.snapshot` (contract §6.17, spec §10): a self-contained copy of a realm's store
//! with a fresh data generation, published without ever overwriting a file.
//!
//! In `ready` the copy attests the head admin's own journal commit returned: the
//! staged events are flushed first, the copy is taken under the same journal lock,
//! and `snapshot.taken` records the generation and that head; its seq is the copy's
//! `taken_seq`. In `awaiting_finalise` the copy attests nothing and nothing is journaled;
//! that is only for a store that really was put back (its generation is not the witness's).
use super::apply::not_ready;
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
use nbm_journal::{commit, Actor, CommitCtx, Event, IntentExtra, JournalFile, OpCommit, ZERO_HASH};
use nbm_store::snapshot::{write_snapshot, SnapshotCopy};
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::{meta, open_store, Head, OpenMode, StoreError};
use nbm_types::{Clock, ErrorCode, NbmError, RealmId, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// The intent op of the `snapshot.taken` commit.
pub(crate) const SNAPSHOT_OP: &str = "export.snapshot";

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
}

pub async fn export_snapshot(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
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
    };
    let copied = match precheck(ctx, id).await? {
        None => Ok(ctx.pool.run(move || ready_copy(&job)).await),
        Some(Flush::NotReady(RealmState::AwaitingFinalise)) => {
            Ok(ctx.pool.run(move || awaiting_copy(&job)).await)
        }
        Some(Flush::NotReady(state)) => Err(not_ready(state.as_str())),
        Some(Flush::Refused) => Err(integrity(slug)),
        Some(Flush::IntentOpen) => Err(intent_conflict(slug)),
        Some(Flush::Done) => Err(NbmError::new(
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

/// Flushes, copies and journals `snapshot.taken`, all on one locked journal file.
fn ready_copy(j: &Job) -> Result<Copied, NbmError> {
    crate::space::before_commit(&j.paths);
    let mut store =
        open_store(&j.paths.store(&j.id), &j.id, OpenMode::Admin).map_err(store_err(&j.slug))?;
    let mut journal = JournalFile::open(&j.paths.realm_journal(&j.id))?;
    let mut c = CommitCtx {
        journal: &mut journal,
        realm_id: &j.id,
        witness_dir: &j.paths.witness_dir(),
        clock: &*j.clock,
        actor: Actor::Socket(&j.actor),
    };
    let head = commit(&mut c, &mut store, None)?;
    let copy =
        write_snapshot(&store, &j.tmp, j.generation, Some(head)).map_err(store_err(&j.slug))?;
    fault_point!("export_snapshot.copied");
    let subject = json!({
        "generation_sha256": hex32(&Sha256::digest(j.generation).into()),
        "head": head_to_value(head),
    });
    let op = OpCommit {
        name: SNAPSHOT_OP,
        store_effects: &|_| Ok(()),
        admin_lines: vec![(Event::SnapshotTaken, subject, json!({}))],
        intent_extra: IntentExtra {
            args_redacted: j.args.clone(),
            ..IntentExtra::default()
        },
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    // `snapshot.taken` is the commit's last line.
    let taken = commit(&mut c, &mut store, Some(op))?;
    Ok((head, Some(taken.seq), copy))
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
    crate::to_wal::ensure_wal(&j.paths, &j.id, &to_nbm)?;
    let store = open_store(&path, &j.id, OpenMode::Admin).map_err(&to_nbm)?;
    let gen = store.read_tx(|tx| Ok(meta::get(tx)?.data_generation));
    let witness = read_gen(&j.paths.witness_dir(), &j.id).ok().flatten();
    if witness.is_some() && witness == gen.as_ref().ok().copied() {
        eprintln!(
            "admin: export.snapshot of {}: the store carries the witness generation but reads as awaiting finalise; no copy was made",
            j.slug
        );
        return Err(NbmError::new(
            ErrorCode::RealmNotReady,
            Some("/args/realm".into()),
            format!("Realm {} reads as awaiting finalise although its store was not put back, so a backup of it would attest nothing.", j.slug),
            "Check health and admin's log for this realm; take the backup once it is ready, or restore a snapshot and run restore.finalise.",
        ));
    }
    let copy = write_snapshot(&store, &j.tmp, j.generation, None).map_err(&to_nbm)?;
    let nothing = Head {
        seq: 0,
        hash: ZERO_HASH,
    };
    Ok((nothing, None, copy))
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

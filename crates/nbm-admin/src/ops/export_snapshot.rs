//! `export.snapshot` (contract §6.17, spec §10): a self-contained copy of a realm's store
//! with a fresh data generation, published without ever overwriting a file.
//!
//! In `ready` the copy attests the head admin's own journal commit returned: the staged
//! events are flushed first under the realm's lock, the copy's read transaction is begun,
//! and only then are the realm's lock and the journal let go, so the realm's other ops, the
//! flusher and `front` work on while the store is copied. The lock is taken again for
//! `snapshot.taken`, which records the generation and that head; its seq is the copy's
//! `taken_seq`. In `awaiting_finalise` the copy attests nothing and nothing is journaled;
//! that is only for a store that really was put back (its generation is not the witness's).
//!
//! The whole op has [`EXPORT_DEADLINE`] from the request's arrival. Work that waits on
//! others (the realm's lock, its checks, the flush ahead of the copy, a realm that changed
//! during the copy) ends with `store_settling`; the copy and the steps after it, whose time
//! grows with the store, end with `export_too_slow`.
use super::apply::{not_ready, refuse_state};
use super::export_copy::{awaiting_copy, commit_taken, ready_copy, Made};
use super::read::resolve;
use super::realm_op::{intent_conflict, no_open_intent};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::export_file::{discard, not_taken, stage};
use crate::export_watch::{too_slow_rate, Exports};
use crate::flush::{precheck, Flush};
use crate::paths::Paths;
use crate::secret::random_bytes;
use crate::state::RealmState;
use crate::timefmt::{rfc3339, stamp};
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::StoreError;
use nbm_types::{Clock, ErrorCode, NbmError, RealmId, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit as Turn};

/// The intent op of the `snapshot.taken` commit.
pub(crate) const SNAPSHOT_OP: &str = "export.snapshot";

/// How long after the request arrives `export.snapshot` must have answered: lock waits,
/// checks, the flush, the copy, its digests, `snapshot.taken` and publishing included. It
/// ends well before the 120-second client timeout contract 2.8 asks for this op.
pub(crate) const EXPORT_DEADLINE: Duration = Duration::from_secs(100);

/// A failure this close to the deadline is taken as the deadline's doing.
const SLACK: Duration = Duration::from_millis(250);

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

/// What the copy's work on the store pool needs, owned so it can move there.
pub(super) struct Job {
    pub paths: Paths,
    pub slug: String,
    pub id: RealmId,
    pub tmp: std::path::PathBuf,
    pub generation: [u8; 32],
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub actor: String,
    pub args: Value,
    /// When the request arrived.
    pub started: Instant,
    pub deadline: Duration,
    exports: Exports,
    /// Test hook: a pause after each step of the copy.
    #[cfg(feature = "test-hooks")]
    pub step_pause: Duration,
}

/// Test hook: a duration in milliseconds from a file in admin's run directory.
#[cfg(feature = "test-hooks")]
fn hook_ms(paths: &Paths, name: &str) -> Option<Duration> {
    let text = std::fs::read_to_string(paths.admin_dir().join(name)).ok()?;
    text.trim().parse().ok().map(Duration::from_millis)
}

impl Job {
    /// What is left of the deadline.
    pub fn left(&self) -> Duration {
        self.deadline.saturating_sub(self.started.elapsed())
    }

    pub fn stopping(&self) -> bool {
        self.exports.stopping()
    }

    /// Whether the next step or commit may start: time is left and admin is not stopping.
    pub fn may_go_on(&self) -> bool {
        !self.stopping() && !self.left().is_zero()
    }

    /// Runs `f` within what is left of the deadline: a statement or copy step still running
    /// when it ends is stopped.
    pub fn within<T>(&self, f: impl FnOnce() -> Result<T, NbmError>) -> Result<T, NbmError> {
        let left = self.left();
        if left.is_zero() {
            return Err(NbmError::internal("no time was left", ""));
        }
        nbm_store::within(left, f)
    }

    /// Whether `e` (an interrupted statement or integrity check, a stopped copy step, no
    /// time left) came from the deadline or a stop. Other refusals pass through as they are.
    fn came_from_end(&self, e: &NbmError) -> bool {
        use ErrorCode::{ExportTooSlow, Internal, StoreSettling};
        matches!(e.code, Internal | StoreSettling | ExportTooSlow)
            && (self.stopping() || self.left() <= SLACK)
    }

    /// `e` from work that waits on others (a flush, a store that would not open): past the
    /// deadline `store_settling` naming `what`, during a stop the stop's refusal.
    pub fn late(&self, e: NbmError, what: &str) -> NbmError {
        if !self.came_from_end(&e) {
            e
        } else if self.stopping() {
            self.stopped()
        } else {
            self.settling(what)
        }
    }

    /// `e` from work whose time grows with the store (the copy, its digests, the drain ahead
    /// of `snapshot.taken`): past the deadline `export_too_slow`, naming the store's `size`
    /// and the rate reached since `since` with `done` bytes; during a stop the stop's refusal.
    pub fn bound(&self, e: NbmError, size: u64, done: u64, since: Instant) -> NbmError {
        if !self.came_from_end(&e) {
            e
        } else if self.stopping() {
            self.stopped()
        } else {
            self.too_slow(size, done, since)
        }
    }

    /// The retryable refusal of an export that did not get its turn or saw the realm change.
    pub fn settling(&self, why: &str) -> NbmError {
        eprintln!(
            "admin: export.snapshot of {}: nothing was kept: {why}",
            self.slug
        );
        NbmError::new(
            ErrorCode::StoreSettling,
            Some("/args/realm".into()),
            format!(
                "Realm {}'s store could not be exported now: {why}, so nothing was kept.",
                self.slug
            ),
            "Retry export.snapshot up to 3 times, 10 seconds apart. If it is still refused, tell the owner: the realm is busy with other work or its store is being written heavily.",
        )
    }

    pub fn stopped(&self) -> NbmError {
        self.settling("admin is stopping")
    }

    /// The refusal of a copy that ran out of time at the rate the disk reached; `health`
    /// then warns with `store_export_slow`.
    fn too_slow(&self, size: u64, done: u64, since: Instant) -> NbmError {
        let (took, limit) = (since.elapsed(), self.deadline.as_secs());
        self.exports
            .ran_out(self.id, size, self.started.elapsed(), self.deadline);
        let rate = too_slow_rate(done, took);
        eprintln!(
            "admin: export.snapshot of {}: ran out of its {limit} s at {rate} MB/s ({done} of {size} bytes in {} s)",
            self.slug,
            took.as_secs()
        );
        NbmError::new(
            ErrorCode::ExportTooSlow,
            Some("/args/realm".into()),
            format!(
                "The store of realm {} holds {size} bytes; its copy reached {rate} MB/s ({done} bytes in {} s) and, with the steps after it, did not finish within the {limit} seconds export.snapshot has, so nothing was kept.",
                self.slug,
                took.as_secs()
            ),
            "Retrying in this run does not help: the data disk is slower than a store of this size needs. Tell the owner: health warns with store_export_slow; back up the data volume as a whole for this realm, or give admin's data a faster disk.",
        )
    }
}

/// The realm's lock with a copy turn (at most two copies run at once, so exports never
/// take every store thread), within the deadline. Neither is held while waiting for the
/// other: a realm locked for long holds up only its own exports, and a ready realm's ops
/// never wait for other realms' copies.
async fn lock_and_turn(ctx: &Ctx, j: &Job) -> Result<(OwnedMutexGuard<()>, Turn), NbmError> {
    loop {
        let realm = lock(ctx, j).await?;
        if let Some(t) = ctx.exports.try_turn() {
            return Ok((realm, t));
        }
        drop(realm);
        drop(tokio::select! {
            t = tokio::time::timeout(j.left(), ctx.exports.turn()) => {
                t.map_err(|_| j.settling("other exports' copies did not end in time"))?
            }
            () = j.exports.until_stopped() => return Err(j.stopped()),
        });
    }
}

/// The realm's lock, waited for within the deadline; a stop ends the wait.
async fn lock(ctx: &Ctx, j: &Job) -> Result<OwnedMutexGuard<()>, NbmError> {
    tokio::select! {
        g = tokio::time::timeout(j.left(), ctx.locks.lock(&j.id)) => {
            g.map_err(|_| j.settling("the realm's earlier operations did not end in time"))
        }
        () = j.exports.until_stopped() => Err(j.stopped()),
    }
}

/// The flush checks ([`precheck`]), within the deadline; a stop ends the wait.
async fn checked(ctx: &Ctx, j: &Job) -> Result<Option<Flush>, NbmError> {
    tokio::select! {
        r = tokio::time::timeout(j.left(), precheck(ctx, j.id)) => {
            r.map_err(|_| j.settling("the realm's checks did not finish in time"))?
        }
        () = j.exports.until_stopped() => Err(j.stopped()),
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
    let now = ctx.clock.now();
    let taken_at = rfc3339(now)?;
    let staged = stage(
        &ctx.paths.export_dir(),
        &format!("{id}-{}.sqlite", stamp(now)?),
    );
    let job = Arc::new(Job {
        paths: ctx.paths.clone(),
        slug: slug.to_owned(),
        id,
        tmp: staged.tmp.clone(),
        generation: random_bytes::<32>()?,
        clock: Arc::clone(&ctx.clock),
        actor: req.actor.clone(),
        args: req.args.clone(),
        started,
        #[cfg(feature = "test-hooks")]
        deadline: hook_ms(&ctx.paths, "test-export-deadline-ms").unwrap_or(EXPORT_DEADLINE),
        #[cfg(not(feature = "test-hooks"))]
        deadline: EXPORT_DEADLINE,
        exports: ctx.exports.clone(),
        #[cfg(feature = "test-hooks")]
        step_pause: hook_ms(&ctx.paths, "test-copy-step-pause-ms").unwrap_or_default(),
    });
    if job.stopping() {
        return Err(job.stopped());
    }
    let (realm, _turn) = lock_and_turn(ctx, &job).await?;
    no_open_intent(&ctx.paths, &id, slug)?;
    not_taken(&staged)?;
    let file = staged.name.clone();
    let state = checked(ctx, &job).await?;
    // From here a partial file may exist: a stop waits for this export to remove it.
    let _running = ctx.exports.running();
    let made = match state {
        None => {
            let (j, s) = (Arc::clone(&job), staged.clone());
            match ctx.pool.run(move || ready_copy(&j, realm, &s)).await {
                Ok(copied) => taken_commit(ctx, &a.realm, &job, copied, &staged).await,
                Err(e) => Err(e),
            }
        }
        Some(Flush::NotReady(RealmState::AwaitingFinalise)) => {
            let (j, s) = (Arc::clone(&job), staged.clone());
            ctx.pool.run(move || awaiting_copy(&j, realm, &s)).await
        }
        Some(Flush::NotReady(state)) => Err(refuse_state(state, None)),
        Some(Flush::Refused) => Err(integrity(slug)),
        Some(Flush::IntentOpen) => Err(intent_conflict(slug)),
        Some(Flush::Done | Flush::SpaceLow | Flush::SetAside) => Err(NbmError::internal(
            "The flush check reported a flush it does not run.",
            "Report this; nothing was exported.",
        )),
    };
    let made = match made {
        Ok(m) => m,
        Err(e) => {
            ctx.pool.run(move || discard(&staged)).await;
            return Err(e);
        }
    };
    ctx.exports
        .finished(id, made.copy.bytes, started.elapsed(), job.deadline);
    if made.taken.is_none() {
        eprintln!("admin: export.snapshot of {slug}: {file} attests no journal head (the realm is awaiting finalise)");
    }
    let mut out = json!({
        "file": file,
        "bytes": made.bytes,
        "sha256": hex32(&made.sha256),
        "realm_id": id,
        "realm": slug,
        "store_schema": made.copy.store_schema,
        "journal_head": head_to_value(made.head),
        "taken_at": taken_at,
    });
    if let (Some(t), Some(o)) = (made.taken, out.as_object_mut()) {
        o.insert("taken_seq".into(), t.into());
    }
    Ok(out)
}

/// Takes the realm's lock again after the copy, checks the realm is the one copied and still
/// ready, then journals `snapshot.taken` and publishes the copy under it.
async fn taken_commit(
    ctx: &Ctx,
    slug: &RealmSlug,
    job: &Arc<Job>,
    copied: super::export_copy::Copied,
    staged: &crate::export_file::Staged,
) -> Result<Made, NbmError> {
    // Out of time here: the copy's share of the time says whether the disk was too slow.
    let (bytes, since) = (copied.bytes, copied.since);
    let slow = since.elapsed().as_millis().saturating_mul(2) >= job.deadline.as_millis();
    let late = |e: NbmError| {
        if !job.left().is_zero() || job.stopping() {
            return e;
        }
        if slow {
            return job.too_slow(bytes, bytes, since);
        }
        job.exports
            .ran_out(job.id, bytes, job.started.elapsed(), job.deadline);
        e
    };
    let _realm = lock(ctx, job).await.map_err(late)?;
    match resolve(ctx, slug) {
        Ok((id, _, false)) if id == job.id => {}
        _ => return Err(job.settling("the realm changed while its store was copied")),
    }
    match checked(ctx, job).await.map_err(late)? {
        None => {}
        Some(Flush::Refused) => return Err(integrity(&job.slug)),
        Some(_) => return Err(job.settling("the realm changed while its store was copied")),
    }
    let (j, s) = (Arc::clone(job), staged.clone());
    ctx.pool.run(move || commit_taken(&j, copied, &s)).await
}

#[cfg(test)]
#[path = "export_snapshot_tests.rs"]
mod tests;

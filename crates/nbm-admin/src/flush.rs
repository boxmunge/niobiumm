//! The journal flush (spec §4.3): a journal commit with no op, under the realm's lock. It
//! runs for a marker, on every tick, at start-up, for `journal.export` and on the way out,
//! and takes the realm's marker first, so a flush that empties the outbox leaves no marker
//! behind for rows it journaled. A known realm's marker is only ever taken here, under the
//! realm lock, so taking it can't interleave with `unflushed::settle` reading the outbox
//! and clearing the record: a marker `front` touches after that read stays for the next
//! poll.
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::recover::refuse_gen;
use crate::state::{inspect, RealmState};
use nbm_journal::{flush_while, Actor, CommitCtx, JournalFile};
use nbm_store::Head;
use nbm_types::{Clock, NbmError, RealmId};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A realm's "marker is kept" line is written at most this often (seconds).
const KEPT_LOG_EVERY_SECS: i64 = 60;
/// When each realm's "marker is kept" line was last written. Only realms admin flushes are
/// entered, so its own realm set bounds it.
static KEPT_LOGGED: Mutex<BTreeMap<RealmId, i64>> = Mutex::new(BTreeMap::new());

/// When each realm's "staged events wait for space" line was last written.
static SPACE_LOGGED: Mutex<BTreeMap<RealmId, i64>> = Mutex::new(BTreeMap::new());

/// Whether to write `id`'s once-a-minute line now (a "marker is kept" or a space line).
fn should_log_kept(logged: &mut BTreeMap<RealmId, i64>, id: RealmId, now: i64) -> bool {
    match logged.get(&id) {
        Some(at) if now.saturating_sub(*at) < KEPT_LOG_EVERY_SECS => false,
        _ => {
            logged.insert(id, now);
            true
        }
    }
}

/// What one flush did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flush {
    Done,
    /// The realm isn't `ready`: its staged rows are untrusted until it is finalised.
    NotReady(RealmState),
    /// The store failed its integrity check: the realm is now `awaiting_finalise`.
    Refused,
    /// An interrupted operation is unfinished; recovery (the tick's retry) goes first.
    IntentOpen,
    /// Free space for the journal is under the flush stop: the rows stay staged (and the
    /// realm's unflushed record set) until there is room or an op journals them.
    SpaceLow,
    /// The realm was set aside at start-up (`crate::startup`); nothing is done for it.
    SetAside,
}

/// Journals the realm's staged events.
///
/// # Errors
/// Whatever the journal commit refuses (an open intent it leaves for recovery, a store or
/// journal I/O error).
pub async fn flush_realm(ctx: &Ctx, id: RealmId) -> Result<Flush, NbmError> {
    let _realm = ctx.locks.lock(&id).await;
    flush_locked(ctx, id, Pace::AtOnce).await
}

/// [`flush_realm`] for the flusher's marker poll, which rows `front` stages drive: while the
/// journal is held, rows that would only be counted may wait for one count line a minute
/// (`nbm_journal::flush_coalescing`).
///
/// # Errors
/// As [`flush_realm`].
pub async fn flush_realm_for_marker(ctx: &Ctx, id: RealmId) -> Result<Flush, NbmError> {
    let _realm = ctx.locks.lock(&id).await;
    flush_locked(ctx, id, Pace::Coalesce).await
}

/// Whether a flush may leave counted-only rows staged while the journal is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pace {
    AtOnce,
    Coalesce,
}

/// The checks `flush_realm` runs before committing: a tampered store is refused (the realm
/// goes to `awaiting_finalise`), an open intent waits for recovery, and a realm that isn't
/// `ready` is left alone. `None` means "ready, commit now". The caller holds the realm lock.
///
/// # Errors
/// A store or registry I/O failure while refusing a tampered store.
pub(crate) async fn precheck(ctx: &Ctx, id: RealmId) -> Result<Option<Flush>, NbmError> {
    let (paths, clock) = (ctx.paths.clone(), ctx.clock.now());
    let found = {
        let paths = paths.clone();
        ctx.pool
            .run(move || inspect(&paths, &id, false, clock))
            .await
    };
    // An open finalise owns the store until it seals (its steps write the put-back store
    // before the witness knows it); recovery's retry goes first.
    if found.tampered && found.intent.open() && finalise_open(&paths, &id) {
        return Ok(Some(Flush::IntentOpen));
    }
    if found.tampered {
        if ctx.pool.run(move || refuse_gen(&paths, &id, clock)).await? {
            eprintln!(
                "admin: the store of {id} failed its integrity check; the realm is awaiting finalise"
            );
            return Ok(Some(Flush::Refused));
        }
        return Ok(Some(Flush::NotReady(found.state)));
    }
    // An open intent waits for recovery, except a finalise ended here because the store it
    // replaced is back (`end_if_rolled_back`); a parked finalise then waits no more.
    let end = move || crate::ops::finalise::end_if_rolled_back(&paths, &id, clock);
    if found.intent.open() {
        if found.state != RealmState::Ready || !ctx.pool.run(end).await? {
            return Ok(Some(Flush::IntentOpen));
        }
        ctx.parked.unpark(&id);
    }
    if found.state != RealmState::Ready {
        return Ok(Some(Flush::NotReady(found.state)));
    }
    Ok(None)
}

/// The realm's open intent is a `restore.finalise`.
pub(crate) fn finalise_open(paths: &Paths, id: &RealmId) -> bool {
    matches!(nbm_journal::read_intent(&paths.witness_dir(), id), Ok(Some(r)) if r.op == "restore.finalise")
}

/// `flush_realm`'s body for a caller that already holds the realm lock. The marker is
/// taken before the checks, so a realm that isn't ready keeps its evidence in the record
/// rather than in a marker the next poll finds again.
///
/// # Errors
/// As [`flush_realm`].
pub(crate) async fn flush_locked(ctx: &Ctx, id: RealmId, pace: Pace) -> Result<Flush, NbmError> {
    if ctx.starting.set_aside(&id).is_some() {
        return Ok(Flush::SetAside);
    }
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    let taken = ctx
        .pool
        .run(move || crate::unflushed::take_marker(&paths, &id))
        .await;
    if let Err(e) = taken {
        let mut logged = KEPT_LOGGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if should_log_kept(&mut logged, id, now) {
            eprintln!("admin: {id}'s marker is kept: {} ({})", e.message, e.fix);
        }
    }
    if let Some(done) = precheck(ctx, id).await? {
        return Ok(done);
    }
    let paths = ctx.paths.clone();
    let clock = std::sync::Arc::clone(&ctx.clock);
    ctx.pool
        .run(move || {
            nbm_store::within(FLUSH_HARD_BUDGET, || {
                if !crate::space::before_flush(&paths) {
                    return space_low(&paths, &id);
                }
                let mut store = crate::wal_verdict::open_checked(&paths, &id)?;
                let mut gate = Gate::new(&paths, id, crate::space::before_flush);
                drain_into(&paths, id, &*clock, &mut store, pace, &mut gate)?;
                crate::quota::after_flush(&paths, &id);
                crate::unflushed::settle(&paths, &id, &mut store)?;
                Ok(match gate.stop {
                    Some(Stop::Space) => Flush::SpaceLow,
                    Some(Stop::Budget) => {
                        eprintln!(
                            "admin: the flush of {id} stopped after {} s; its other staged events wait for the next flush",
                            FLUSH_BUDGET.as_secs()
                        );
                        Flush::Done
                    }
                    None => Flush::Done,
                })
            })
        })
        .await
}

/// A flush stopped for space before it began: the unflushed record is set only while rows
/// wait, so an empty outbox reads as flushed.
fn space_low(paths: &Paths, id: &RealmId) -> Result<Flush, NbmError> {
    let mut store = crate::wal_verdict::open_checked(paths, id)?;
    crate::unflushed::settle(paths, id, &mut store)?;
    let waiting = crate::unflushed::pending(paths, id);
    Ok(if waiting {
        Flush::SpaceLow
    } else {
        Flush::Done
    })
}

/// How long one flush keeps committing: past it, the flush stops between commits and
/// leaves the rest staged, so one realm's backlog can't hold the flusher or the tick.
pub const FLUSH_BUDGET: Duration = Duration::from_secs(60);
/// The most one flush may take in all: a statement still running past it is stopped.
const FLUSH_HARD_BUDGET: Duration = nbm_store::ADMIN_STATEMENT_LIMIT;
/// The realm's quota is checked again after this many commits (free space before each).
const CHECK_EVERY_COMMITS: usize = 16;

/// Why a flush stopped with rows still staged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Space,
    Budget,
}

/// Asked between a flush's commits whether to go on.
struct Gate<'a> {
    paths: &'a Paths,
    id: RealmId,
    started: Instant,
    commits: usize,
    /// Whether the flush may go on for space (`crate::space::before_flush`), asked before
    /// every commit.
    space: fn(&Paths) -> bool,
    stop: Option<Stop>,
}

impl<'a> Gate<'a> {
    fn new(paths: &'a Paths, id: RealmId, space: fn(&Paths) -> bool) -> Self {
        Self {
            paths,
            id,
            started: Instant::now(),
            commits: 0,
            space,
            stop: None,
        }
    }

    fn go_on(&mut self) -> bool {
        self.commits = self.commits.saturating_add(1);
        if self.started.elapsed() >= FLUSH_BUDGET {
            self.stop = Some(Stop::Budget);
            return false;
        }
        if self.commits.is_multiple_of(CHECK_EVERY_COMMITS) {
            // A journal past its quota is held, so the next commits count rows instead.
            crate::quota::after_flush(self.paths, &self.id);
        }
        if !(self.space)(self.paths) {
            self.stop = Some(Stop::Space);
            return false;
        }
        true
    }
}

/// Journals every staged row of the realm, in bounded commits, and returns the new head.
/// Blocking; the caller holds the realm lock and has checked the realm is ready. A key
/// change's drain before its intent: like a plain flush it journals nothing while free space
/// is under the flush stop, and it stops for time ([`FLUSH_BUDGET`]). Stopped for time, it
/// refuses, to be retried. Stopped for space, it refuses (a scheduled rotation, which the
/// tick retries every tick) unless the caller may `leave` the rest staged: its commit then
/// takes at most one more batch ahead of its line (`commit_op::run_key_change`).
///
/// # Errors
/// As [`flush_realm`]; `conflict` when staged rows were still waiting for time, or for space
/// and the caller may not leave them.
pub(crate) fn drain_blocking(
    paths: &Paths,
    id: RealmId,
    clock: &dyn Clock,
    leave: bool,
) -> Result<Head, NbmError> {
    nbm_store::within(FLUSH_HARD_BUDGET, || {
        let mut store = crate::wal_verdict::open_checked(paths, &id)?;
        let mut gate = Gate::new(paths, id, crate::space::before_flush);
        let head = drain_into(paths, id, clock, &mut store, Pace::AtOnce, &mut gate)?;
        if let Some(stop) = gate.stop.filter(|s| !(leave && *s == Stop::Space)) {
            let why = match stop {
                Stop::Space => "free space for the journal is under the flush stop (health: journal_space_low), so they and this scheduled key change wait; the tick retries it by itself",
                Stop::Budget => "they were still being journaled when the time budget ran out",
            };
            return Err(NbmError::conflict(
                format!("Staged events of {id} wait to be journaled: {why}."),
                "Free space on the journal volume if it is low, then retry.",
            ));
        }
        Ok(head)
    })
}

/// [`drain_blocking`] on a store the caller has open.
fn drain_into(
    paths: &Paths,
    id: RealmId,
    clock: &dyn Clock,
    store: &mut nbm_store::Store,
    pace: Pace,
    gate: &mut Gate<'_>,
) -> Result<Head, NbmError> {
    let mut journal = JournalFile::open(&paths.realm_journal(&id))?;
    if !gate.go_on() {
        return Ok(journal.head());
    }
    let mut c = CommitCtx {
        journal: &mut journal,
        realm_id: &id,
        witness_dir: &paths.witness_dir(),
        clock,
        actor: Actor::System,
    };
    let coalesce = pace == Pace::Coalesce;
    Ok(flush_while(&mut c, store, coalesce, &mut || gate.go_on())?.head)
}

/// Flushes every known realm; a failure is logged and never stops the others. Returns how
/// many realms failed.
pub async fn flush_all(ctx: &Ctx) -> usize {
    let (realms, too_new) = ctx.realms.all();
    if too_new {
        return 0;
    }
    let mut failed = 0_usize;
    for id in realms.keys() {
        let out = flush_realm(ctx, *id).await;
        failed = failed.saturating_add(usize::from(out.is_err()));
        log_flush(*id, out);
    }
    failed
}

/// Logs what a flush could not do.
pub(crate) fn log_flush(id: RealmId, out: Result<Flush, NbmError>) {
    match out {
        Ok(Flush::Done | Flush::Refused | Flush::SetAside) => {}
        Ok(Flush::NotReady(s)) => {
            eprintln!(
                "admin: {id} is {}; its staged events were not flushed",
                s.as_str()
            );
        }
        Ok(Flush::IntentOpen) => {
            eprintln!("admin: {id} has an unfinished operation; its flush waits for the retry");
        }
        Ok(Flush::SpaceLow) => {
            let mut logged = SPACE_LOGGED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            if should_log_kept(&mut logged, id, now) {
                eprintln!(
                    "admin: free space for the journal is under {} bytes; {id}'s staged events wait in its store until there is room or an operation journals them",
                    crate::space::FLUSH_STOP_BYTES
                );
            }
        }
        Err(e) => eprintln!("admin: the flush of {id} failed: {} ({})", e.message, e.fix),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_kept_marker_is_logged_once_a_minute_per_realm() {
        let mut log = BTreeMap::new();
        let (a, b) = (
            RealmId::parse("rlm_01jf0000000000000000000001").unwrap(),
            RealmId::parse("rlm_01jf0000000000000000000002").unwrap(),
        );
        assert!(should_log_kept(&mut log, a, 1000));
        assert!(!should_log_kept(&mut log, a, 1059));
        assert!(should_log_kept(&mut log, b, 1001));
        assert!(should_log_kept(&mut log, a, 1060));
    }

    fn rid() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000001").unwrap()
    }

    /// A flush looks at free space before every commit and stops as soon as it is low.
    #[test]
    fn a_flush_checks_space_before_every_commit() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::new(d.path().to_path_buf());
        let mut gate = Gate::new(&paths, rid(), |_: &Paths| false);
        assert!(!gate.go_on());
        assert_eq!(gate.stop, Some(Stop::Space));
        let mut roomy = Gate::new(&paths, rid(), |_: &Paths| true);
        assert!((0..CHECK_EVERY_COMMITS * 2).all(|_| roomy.go_on()));
    }

    /// A flush past its time budget stops between commits.
    #[test]
    fn a_flush_stops_at_its_budget() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::new(d.path().to_path_buf());
        let mut gate = Gate::new(&paths, rid(), |_: &Paths| true);
        assert!(gate.go_on());
        gate.started = Instant::now().checked_sub(FLUSH_BUDGET).unwrap();
        assert!(!gate.go_on());
        assert_eq!(gate.stop, Some(Stop::Budget));
    }
}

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
use nbm_journal::{commit, Actor, CommitCtx, JournalFile};
use nbm_store::{open_store, Head, OpenMode};
use nbm_types::{Clock, NbmError, RealmId};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// A realm's "marker is kept" line is written at most this often (seconds).
const KEPT_LOG_EVERY_SECS: i64 = 60;
/// When each realm's "marker is kept" line was last written. Only realms admin flushes are
/// entered, so its own realm set bounds it.
static KEPT_LOGGED: Mutex<BTreeMap<RealmId, i64>> = Mutex::new(BTreeMap::new());

/// Whether to write `id`'s "marker is kept" line now (once a minute per realm).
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
    flush_locked(ctx, id).await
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
    if found.tampered && found.intent_open && finalise_open(&paths, &id) {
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
    if found.intent_open {
        return Ok(Some(Flush::IntentOpen));
    }
    if found.state != RealmState::Ready {
        return Ok(Some(Flush::NotReady(found.state)));
    }
    Ok(None)
}

/// The realm's open intent is a `restore.finalise`.
fn finalise_open(paths: &Paths, id: &RealmId) -> bool {
    matches!(nbm_journal::read_intent(&paths.witness_dir(), id), Ok(Some(r)) if r.op == "restore.finalise")
}

/// `flush_realm`'s body for a caller that already holds the realm lock. The marker is
/// taken before the checks, so a realm that isn't ready keeps its evidence in the record
/// rather than in a marker the next poll finds again.
///
/// # Errors
/// As [`flush_realm`].
pub(crate) async fn flush_locked(ctx: &Ctx, id: RealmId) -> Result<Flush, NbmError> {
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
            let mut store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
            drain_into(&paths, id, &*clock, &mut store)?;
            crate::quota::after_flush(&paths, &id);
            crate::unflushed::settle(&paths, &id, &mut store)?;
            Ok(Flush::Done)
        })
        .await
}

/// Journals every staged row of the realm, in bounded commits, and returns the new head.
/// Blocking; the caller holds the realm lock and has checked the realm is ready.
///
/// # Errors
/// As [`flush_realm`].
pub(crate) fn drain_blocking(
    paths: &Paths,
    id: RealmId,
    clock: &dyn Clock,
) -> Result<Head, NbmError> {
    let mut store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
    drain_into(paths, id, clock, &mut store)
}

/// [`drain_blocking`] on a store the caller has open.
fn drain_into(
    paths: &Paths,
    id: RealmId,
    clock: &dyn Clock,
    store: &mut nbm_store::Store,
) -> Result<Head, NbmError> {
    crate::space::before_flush(paths);
    let mut journal = JournalFile::open(&paths.realm_journal(&id))?;
    let mut c = CommitCtx {
        journal: &mut journal,
        realm_id: &id,
        witness_dir: &paths.witness_dir(),
        clock,
        actor: Actor::System,
    };
    commit(&mut c, store, None)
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
}

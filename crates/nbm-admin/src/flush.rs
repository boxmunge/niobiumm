//! The journal flush (spec §4.3): a journal commit with no op, under the realm's lock. It
//! runs for a marker, on every tick and at start-up.
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::recover::refuse_gen;
use crate::state::{inspect, RealmState};
use nbm_journal::{commit, Actor, CommitCtx, JournalError, JournalFile};
use nbm_store::{open_store, Head, OpenMode};
use nbm_types::{Clock, NbmError, RealmId};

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

/// `flush_realm`'s body for a caller that already holds the realm lock.
///
/// # Errors
/// As [`flush_realm`].
pub(crate) async fn flush_locked(ctx: &Ctx, id: RealmId) -> Result<Flush, NbmError> {
    flush_classified(ctx, id).await.map_err(|f| f.error)
}

/// A failed flush, with whether the realm's journal itself could not be opened or read.
pub(crate) struct FlushFailure {
    pub error: NbmError,
    /// The journal is `Corrupt`, `TooNew`, `Torn` or `BadRecord`.
    pub journal_unreadable: bool,
}

impl From<NbmError> for FlushFailure {
    fn from(error: NbmError) -> Self {
        Self {
            error,
            journal_unreadable: false,
        }
    }
}

impl From<nbm_store::StoreError> for FlushFailure {
    fn from(e: nbm_store::StoreError) -> Self {
        NbmError::from(e).into()
    }
}

/// [`flush_locked`], keeping the journal-open failure's kind for the caller.
pub(crate) async fn flush_classified(ctx: &Ctx, id: RealmId) -> Result<Flush, FlushFailure> {
    if let Some(done) = precheck(ctx, id).await? {
        return Ok(done);
    }
    let paths = ctx.paths.clone();
    let clock = std::sync::Arc::clone(&ctx.clock);
    ctx.pool
        .run(move || {
            drain_blocking(&paths, id, &*clock)?;
            crate::quota::after_flush(&paths, &id);
            let mut store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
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
) -> Result<Head, FlushFailure> {
    let mut store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
    let mut journal = JournalFile::open(&paths.realm_journal(&id)).map_err(|e| FlushFailure {
        journal_unreadable: matches!(
            e,
            JournalError::Corrupt { .. }
                | JournalError::TooNew { .. }
                | JournalError::Torn { .. }
                | JournalError::BadRecord { .. }
        ),
        error: e.into(),
    })?;
    let mut c = CommitCtx {
        journal: &mut journal,
        realm_id: &id,
        witness_dir: &paths.witness_dir(),
        clock,
        actor: Actor::System,
    };
    Ok(commit(&mut c, &mut store, None)?)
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
        Ok(Flush::Done | Flush::Refused) => {}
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

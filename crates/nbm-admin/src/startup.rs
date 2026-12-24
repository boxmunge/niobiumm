//! Admin's start-up work on the stores (migrations, interrupted operations, the registry and
//! the journal flush), the note that marks it in progress (`crate::start_note`), and the
//! `starting` state reported while it runs after the socket is bound.
//!
//! Nothing else works on the stores while it runs: the flusher, the tick and recovery's retry
//! start once it is done, reports read no store until then, and other ops are refused. So
//! when a start ends without a stop while the note names one realm's step, that step was the
//! only work running. The first such end only carries over (the next start serves first and
//! runs the step again); a second one in a row at the same step of the same realm sets that
//! realm aside (`crate::set_aside`): admin does no work on it, front treats it as not ready,
//! it reports `start_up_failed`, and its ops other than `realm.retry_start_up`,
//! `restore.finalise` and `realm.tombstone` are refused. An end while no realm step runs is
//! charged to no realm.
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::recover::RecoveryReport;
use crate::server::io_fail;
use crate::start_note::{self, Doing};
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::task::JoinHandle;

/// How long start-up work that failed while admin serves waits before it runs again.
#[cfg(not(feature = "test-hooks"))]
const RETRY_EVERY: Duration = crate::tick::RECOVERY_RETRY_EVERY;
#[cfg(feature = "test-hooks")]
const RETRY_EVERY: Duration = Duration::from_millis(100);

/// On while start-up work runs with the socket already bound. It is set before the first
/// connection is accepted and only ever cleared, so an op admitted while it is off never
/// sees it on. While the work is being retried after a failure, the failure is kept too.
#[derive(Debug, Default)]
pub struct Starting {
    on: AtomicBool,
    done: tokio::sync::Notify,
    failed: Mutex<Option<String>>,
    /// Realms set aside, with the start-up step that ended admin while it worked on each.
    aside: Mutex<crate::set_aside::Aside>,
    /// The realm step during which the last start ended, until it runs to its end once.
    strike: Mutex<Option<(String, RealmId)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Starting {
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    pub(crate) fn set(&self, on: bool) {
        self.on.store(on, Ordering::Release);
        if !on {
            self.done.notify_waiters();
        }
    }

    /// Returns once start-up work is not running.
    pub(crate) async fn wait_done(&self) {
        loop {
            let notified = self.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_on() {
                return;
            }
            notified.await;
        }
    }

    fn set_failed(&self, why: Option<String>) {
        *lock(&self.failed) = why;
    }

    /// Why the last run of the start-up work failed, while it is being retried.
    #[must_use]
    pub(crate) fn failed(&self) -> Option<String> {
        lock(&self.failed).clone()
    }

    /// The start-up step that ended admin twice in a row while it worked on `id`, when `id`
    /// is set aside.
    #[must_use]
    pub fn set_aside(&self, id: &RealmId) -> Option<String> {
        lock(&self.aside).get(id).cloned()
    }
}

/// Takes realms out of the set-aside file and rebuilds the registry, so front serves them.
///
/// # Errors
/// `internal` when the set-aside file can't be rewritten (nothing is released then).
async fn release(ctx: &Ctx, ids: &[RealmId]) -> Result<(), NbmError> {
    {
        let mut aside = lock(&ctx.starting.aside);
        let mut kept = aside.clone();
        kept.retain(|id, _| !ids.contains(id));
        if kept.len() == aside.len() {
            return Ok(());
        }
        crate::set_aside::save(&ctx.paths, &kept)?;
        *aside = kept;
    }
    rebuild_registry(ctx).await;
    Ok(())
}

/// [`release`] of one realm after an op that replaced or removed it: the op stands, so a
/// failure is logged.
pub(crate) async fn release_after(ctx: &Ctx, id: RealmId) {
    if let Err(e) = release(ctx, &[id]).await {
        eprintln!("admin: {id} stays set aside, although the op on it succeeded: {e}");
    }
}

async fn rebuild_registry(ctx: &Ctx) {
    let _config = ctx.config_lock.lock().await;
    let (paths, (realms, too_new)) = (ctx.paths.clone(), ctx.realms.all());
    if !too_new {
        ctx.pool
            .run(move || crate::registry::rebuild_logged(&paths, &realms))
            .await;
    }
}

/// What realm reports show for realm `id`: `start_up_failed` while it is set aside,
/// `starting` while start-up work runs, otherwise what its store reads as.
#[must_use]
pub(crate) fn shown(
    s: &Starting,
    id: &RealmId,
    starting: bool,
    state: crate::state::RealmState,
) -> &'static str {
    if s.set_aside(id).is_some() {
        "start_up_failed"
    } else if starting {
        "starting"
    } else {
        state.as_str()
    }
}

/// The refusal of an op that needs the stores while start-up work runs.
#[must_use]
pub(crate) fn refusal() -> NbmError {
    NbmError::new(
        ErrorCode::AdminStarting,
        None,
        "admin is still finishing its start-up work on the stores (migrations, interrupted operations, the journal flush)",
        "Wait until realm.status no longer reports the state `starting`, then send the request again.",
    )
}

/// The `admin_starting` instance warning of `health`; `failed` is why the last run of the
/// work failed, while it is being retried.
#[must_use]
pub(crate) fn warning(failed: Option<&str>) -> serde_json::Value {
    let message = match failed {
        None => "admin is serving while it finishes its start-up work on the stores; every realm reports `starting` until it is done.".to_owned(),
        Some(why) => format!(
            "admin is serving, but its start-up work on the stores failed and is retried every {} s; every realm reports `starting` until it succeeds, which needs the cause below dealt with. The last failure: {}",
            RETRY_EVERY.as_secs(),
            nbm_types::logtext::one_line(why, 400)
        ),
    };
    serde_json::json!({"code": "admin_starting", "message": message})
}

/// Reads admin's run directory at start: returns whether this start must serve first (the
/// last start-up ended without a stop before its work was done), sets aside a realm whose
/// step ended the last two starts, keeps aside those set aside earlier, and leaves the note
/// empty. A stop during the work removes the note, so it charges nothing.
pub(crate) async fn begin(ctx: &Ctx) -> Result<bool, NbmError> {
    let (paths, s) = (&ctx.paths, &ctx.starting);
    let dir = paths.admin_dir();
    std::fs::create_dir_all(&dir).map_err(|e| io_fail("cannot create", &dir, &e))?;
    let mut aside = crate::set_aside::load(paths)?;
    let note = start_note::path(paths);
    let serve_first = match std::fs::read_to_string(&note) {
        Ok(text) => {
            match start_note::parse(&text) {
                Some(Doing { step, id, ends }) if ends > 0 => {
                    eprintln!("admin: the last two start-ups ended during the {step} of {id}; that realm is set aside until realm.retry_start_up, restore.finalise or realm.tombstone");
                    aside.insert(id, step);
                    crate::set_aside::save(paths, &aside)?;
                }
                Some(Doing { step, id, .. }) => {
                    eprintln!("admin: the last start-up ended during the {step} of {id}; it runs again, and the realm is set aside if a start ends there again");
                    *lock(&s.strike) = Some((step, id));
                }
                None => {
                    eprintln!("admin: the last start-up ended outside any realm's own step; no realm is set aside")
                }
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(io_fail("cannot read", &note, &e)),
    };
    let any_aside = !aside.is_empty();
    for (id, step) in &aside {
        eprintln!("admin: {id} is set aside (its {step} at start-up)");
    }
    *lock(&s.aside) = aside;
    start_note::blank(paths)?;
    if any_aside {
        rebuild_registry(ctx).await;
    }
    Ok(serve_first)
}

/// Runs the start-up work in the background with the socket bound: every realm reports
/// `starting`, and ops that need the stores are refused with `admin_starting`, until it
/// succeeds. A failed run is retried every [`RETRY_EVERY`], and `health` says why it failed.
/// The caller aborts the returned task on a stop before it removes the note.
pub(crate) fn spawn_in_background(ctx: &Arc<Ctx>) -> JoinHandle<()> {
    ctx.starting.set(true);
    let ctx = Arc::clone(ctx);
    tokio::spawn(async move {
        while let Err(e) = work(&ctx).await {
            eprintln!(
                "admin: start-up work on the stores failed; it runs again in {} s: {} ({})",
                RETRY_EVERY.as_secs(),
                e.message,
                e.fix
            );
            ctx.starting.set_failed(Some(e.message));
            tokio::time::sleep(RETRY_EVERY).await;
        }
        ctx.starting.set_failed(None);
        start_note::clear(&ctx.paths);
        ctx.starting.set(false);
        eprintln!("admin: start-up work on the stores is done");
    })
}

/// Test hook: start-up work waits at `point` while `run/niobiumm/admin/test-hold-<point>`
/// exists.
#[cfg(feature = "test-hooks")]
async fn test_hold(paths: &Paths, point: &str) {
    let hold = paths.admin_dir().join(format!("test-hold-{point}"));
    while hold.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Test hook: start-up work fails after the migrations while
/// `run/niobiumm/admin/test-fail-start-up` exists.
#[cfg(feature = "test-hooks")]
fn test_fail(paths: &Paths) -> Result<(), NbmError> {
    if paths.admin_dir().join("test-fail-start-up").exists() {
        return Err(NbmError::new(
            ErrorCode::Internal,
            None,
            "test-hooks: start-up work fails while test-fail-start-up exists",
            "Remove test-fail-start-up.",
        ));
    }
    Ok(())
}

/// Runs `step` of `id` with the note naming it, unless `id` is set aside (`None`). The note
/// is emptied when the step returns, which also ends a carried-over strike on it.
async fn realm_step<F: Future>(
    ctx: &Ctx,
    step: &str,
    id: RealmId,
    run: impl FnOnce() -> F,
) -> Result<Option<F::Output>, NbmError> {
    if ctx.starting.set_aside(&id).is_some() {
        return Ok(None);
    }
    let key = (step.to_owned(), id);
    let struck = lock(&ctx.starting.strike).as_ref() == Some(&key);
    let doing = Doing {
        step: key.0.clone(),
        id,
        ends: u32::from(struck),
    };
    start_note::mark(&ctx.paths, &doing)?;
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths, &format!("{step}-{id}")).await;
    let out = run().await;
    start_note::blank(&ctx.paths)?;
    if struck {
        *lock(&ctx.starting.strike) = None;
    }
    Ok(Some(out))
}

/// Migrates every store, finishes every interrupted operation, rebuilds the registry and
/// flushes every realm, each realm's step noted while it runs; realms set aside are skipped.
/// A failed run leaves the note empty: nothing is running on a realm while it is retried.
pub(crate) async fn work(ctx: &Arc<Ctx>) -> Result<RecoveryReport, NbmError> {
    let done = work_steps(ctx).await;
    if done.is_err() {
        if let Err(e) = start_note::blank(&ctx.paths) {
            eprintln!("admin: the start-up note could not be emptied after a failed run: {e}");
        }
    }
    done
}

async fn work_steps(ctx: &Arc<Ctx>) -> Result<RecoveryReport, NbmError> {
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths, "start-up").await;
    let ids: Vec<RealmId> = ctx.realms.all().0.keys().copied().collect();
    for id in &ids {
        realm_step(ctx, "migration", *id, || {
            crate::migrate_stores::migrate_realm(ctx, *id)
        })
        .await?;
    }
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths, "between-steps").await;
    #[cfg(feature = "test-hooks")]
    test_fail(&ctx.paths)?;
    let dir = ctx.paths.witness_dir();
    let open = ctx
        .pool
        .run(move || crate::recover::open_intents(&dir))
        .await?;
    let mut recovery = RecoveryReport::default();
    for id in open {
        let done = realm_step(ctx, "recovery", id, || {
            crate::recover::recover_realm(ctx, id)
        });
        if let Some(Some((op, outcome))) = done.await? {
            recovery.recovered.push((id, op, outcome));
        }
    }
    let too_new = registry_after_recovery(ctx).await;
    if !too_new {
        for id in &ids {
            realm_step(ctx, "flush", *id, || async {
                crate::flush::log_flush(*id, crate::flush::flush_realm(ctx, *id).await);
            })
            .await?;
        }
    }
    Ok(recovery)
}

/// A crash after an op's last commit step but before its registry rebuild leaves no intent
/// to trigger the rebuild, so start-up rebuilds the derived index (an empty instance with no
/// registry file keeps none). A too-new instance journal leaves the registry as the only
/// realm set admin has, so it is not rebuilt then: every realm in it is marked
/// journal_too_new instead. Returns whether the instance journal is too new.
async fn registry_after_recovery(ctx: &Ctx) -> bool {
    let (reg_paths, (reg_realms, too_new)) = (ctx.paths.clone(), ctx.realms.all());
    let has_registry = reg_paths.config_dir().join("registry.json").exists();
    if too_new {
        let marked = ctx
            .pool
            .run(move || crate::registry::mark_all_too_new(&reg_paths))
            .await;
        if let Err(e) = marked {
            eprintln!("admin: the registry could not mark every realm journal_too_new: {e}");
        }
    } else if !reg_realms.is_empty() || has_registry {
        ctx.pool
            .run(move || crate::registry::rebuild_logged(&reg_paths, &reg_realms))
            .await;
    }
    too_new
}

/// `realm.retry_start_up` (contract §6.23): takes every realm out of the set-aside file and
/// runs its start-up work now (migration, interrupted operation, registry, flush), as a start
/// does. Returns the realms it released.
///
/// # Errors
/// `internal` when the set-aside file can't be rewritten (nothing is released then).
pub(crate) async fn retry(ctx: &Ctx) -> Result<serde_json::Value, NbmError> {
    let ids: Vec<RealmId> = lock(&ctx.starting.aside).keys().copied().collect();
    if ids.is_empty() {
        return Ok(serde_json::json!({"retried": []}));
    }
    // Released before the work, so recovery and the flush don't skip them.
    {
        let mut aside = lock(&ctx.starting.aside);
        crate::set_aside::save(&ctx.paths, &crate::set_aside::Aside::new())?;
        aside.clear();
    }
    eprintln!("admin: realm.retry_start_up runs the start-up work of {ids:?}");
    let (realms, too_new) = ctx.realms.all();
    for id in ids.iter().filter(|id| realms.contains_key(id)) {
        crate::migrate_stores::migrate_realm(ctx, *id).await;
    }
    for id in &ids {
        crate::recover::recover_realm(ctx, *id).await;
    }
    rebuild_registry(ctx).await;
    if !too_new {
        for id in ids.iter().filter(|id| realms.contains_key(id)) {
            crate::flush::log_flush(*id, crate::flush::flush_realm(ctx, *id).await);
        }
    }
    Ok(serde_json::json!({"retried": ids}))
}

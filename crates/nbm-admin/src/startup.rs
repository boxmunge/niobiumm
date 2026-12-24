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
use crate::start_note::{self, Doing, Note, Strike};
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
    /// What the start-up work last wrote to the note, whether a stop has taken it over, and
    /// the strike this start carries.
    note: Mutex<NoteState>,
}

#[derive(Debug, Default)]
struct NoteState {
    doing: Option<Doing>,
    stopping: bool,
    /// The realm step during which the last start ended, until it runs to its end once.
    strike: Option<Strike>,
}

fn stopping_refusal() -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        "admin is stopping; the start-up work ends here and the next start does it again",
        "None needed.",
    )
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
        lock(&self.aside).get(id).map(|h| h.step.clone())
    }

    /// The realms set aside, as admin holds them (also when the set-aside file could not be
    /// written).
    #[must_use]
    pub(crate) fn aside(&self) -> crate::set_aside::Aside {
        lock(&self.aside).clone()
    }

    /// Whether `realm.retry_start_up` released `id`, set aside, for admin's next start.
    #[must_use]
    pub(crate) fn retry_pending(&self, id: &RealmId) -> bool {
        lock(&self.aside).get(id).is_some_and(|h| h.retry)
    }

    /// Notes that `doing` runs, unless a stop has taken the note over (then the work ends).
    /// A note that can't be written (a full disk, say) never stops the work: it is emptied
    /// and the step runs unnoted, so an end there charges no realm.
    fn note_mark(&self, paths: &Paths, doing: Doing) -> Result<(), NbmError> {
        let mut st = lock(&self.note);
        if st.stopping {
            return Err(stopping_refusal());
        }
        if let Err(e) = start_note::mark(paths, &doing) {
            eprintln!(
                "admin: the start-up note could not name the {} of {}, which runs unnoted (an end there charges no realm): {}",
                doing.step, doing.id, e.message
            );
            empty_note(paths);
        }
        st.doing = Some(doing);
        Ok(())
    }

    /// Whether this start carries a strike on `key`.
    fn struck(&self, key: &Strike) -> bool {
        lock(&self.note).strike.as_ref() == Some(key)
    }

    /// Empties the note, unless a stop has taken it over. `finished` says the step the note
    /// named ran to its end, which ends a strike on it once the note no longer names it.
    fn note_blank(&self, paths: &Paths, finished: bool) {
        let mut st = lock(&self.note);
        if st.stopping {
            return;
        }
        empty_note(paths);
        let done = st.doing.take().map(|d| (d.step, d.id));
        if finished && done.is_some() && done == st.strike {
            st.strike = None;
        }
    }

    /// Removes the note once the start-up work is done, unless a stop has taken it over
    /// (the stop removes it once the work has ended).
    fn note_done(&self, paths: &Paths) {
        let st = lock(&self.note);
        if !st.stopping {
            start_note::clear(paths);
        }
    }

    /// The first thing a stop does while start-up work runs: rewrites the note as
    /// `stopping`, naming the step it interrupts and the strike this start carries, so a kill
    /// that lands before the stop finishes charges no realm and changes no count; from here
    /// on the work writes no note. When the note can't be rewritten it is removed instead,
    /// which charges no realm either.
    pub(crate) fn stop(&self, paths: &Paths) {
        let mut st = lock(&self.note);
        if st.stopping {
            return;
        }
        st.stopping = true;
        if let Err(e) = start_note::stopping(paths, st.doing.as_ref(), st.strike.as_ref()) {
            eprintln!(
                "admin: the start-up note could not be marked stopping, so it is removed: {e}"
            );
            start_note::clear(paths);
        }
    }
}

/// Empties the note; when even that fails, removes it. Either way it names no realm, and a
/// failure is logged: the start-up work carries on.
fn empty_note(paths: &Paths) {
    if let Err(e) = start_note::blank(paths) {
        eprintln!(
            "admin: the start-up note could not be emptied, so it is removed: {}",
            e.message
        );
        start_note::clear(paths);
    }
}

/// After a stop has marked the note: waits until the store work already handed to the
/// blocking pool has finished, so the note goes only once nothing of the start-up work runs.
pub(crate) async fn wind_down(ctx: &Ctx) {
    ctx.pool.drain().await;
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths, "stopping").await;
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
        eprintln!("admin: {id} stays set aside, although the op on it ended it: {e}");
    }
}

async fn rebuild_registry(ctx: &Ctx) {
    let _config = ctx.config_lock.lock().await;
    let (paths, (realms, too_new)) = (ctx.paths.clone(), ctx.realms.all());
    let aside = ctx.starting.aside();
    if !too_new {
        ctx.pool
            .run(move || crate::registry::rebuild_logged(&paths, &realms, &aside))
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
/// last start-up ended before its work was done), sets aside a realm whose step ended the
/// last two starts, keeps aside those set aside earlier except those `realm.retry_start_up`
/// released (their start-up work runs now, with a fresh count) and those a finalise or a
/// tombstone has ended ([`ended_since`]). It leaves the note as it found it: the work empties
/// it when it starts, so a start that ends before then (exit 1) leaves an earlier start's
/// note unchanged. A stop that finished removed the note; one a kill cut short left it
/// `stopping`, which charges nothing and keeps the strike it carried. A set-aside file that
/// can't be rewritten is logged and the realms are held aside in this start only.
pub(crate) async fn begin(ctx: &Ctx) -> Result<bool, NbmError> {
    let (paths, s) = (&ctx.paths, &ctx.starting);
    let dir = paths.admin_dir();
    std::fs::create_dir_all(&dir).map_err(|e| io_fail("cannot create", &dir, &e))?;
    let mut aside = crate::set_aside::load(paths)?;
    crate::ops::retiring::put_back_left(paths, &ctx.realms.all().0);
    let ended = ended_since(ctx, &aside);
    aside.retain(|id, _| !ended.contains(id));
    let released: Vec<RealmId> = aside
        .iter()
        .filter(|(_, h)| h.retry)
        .map(|(id, _)| *id)
        .collect();
    let mut changed = !ended.is_empty();
    if !released.is_empty() {
        aside.retain(|_, h| !h.retry);
        changed = true;
        eprintln!(
            "admin: realm.retry_start_up released {released:?}; their start-up work runs now"
        );
    }
    let note = start_note::path(paths);
    let serve_first = match std::fs::read_to_string(&note) {
        Ok(text) => {
            let parsed = start_note::parse(&text);
            match &parsed {
                Some(Note::Doing(Doing { step, id, ends })) if *ends > 0 => {
                    eprintln!("admin: the last two start-ups ended during the {step} of {id} (an end includes admin being killed, by the box running out of memory too); that realm is set aside until realm.retry_start_up, restore.finalise or realm.tombstone. {}", crate::set_aside::KILLED);
                    let held = crate::set_aside::Held {
                        step: step.clone(),
                        retry: false,
                    };
                    aside.insert(*id, held);
                    changed = true;
                }
                Some(Note::Doing(Doing { step, id, .. })) => {
                    eprintln!("admin: the last start-up ended during the {step} of {id}; it runs again, and the realm is set aside if a start ends there again");
                    lock(&s.note).strike = parsed.clone().and_then(Note::strike);
                }
                Some(Note::Stopping { .. }) => {
                    eprintln!("admin: the last start-up was stopped and ended before the stop finished; no realm is charged");
                    let strike = parsed.clone().and_then(Note::strike);
                    if let Some((step, id)) = &strike {
                        eprintln!("admin: the {step} of {id} still counts the one start that ended during it before");
                    }
                    lock(&s.note).strike = strike;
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
    if changed {
        if let Err(e) = crate::set_aside::save(paths, &aside) {
            eprintln!(
                "admin: the set-aside file could not be rewritten, so this start holds its realms aside without it: {}",
                e.message
            );
        }
    }
    let any_aside = !aside.is_empty();
    for (id, h) in &aside {
        eprintln!("admin: {id} is set aside (its {} at start-up)", h.step);
    }
    *lock(&s.aside) = aside;
    if any_aside || changed {
        rebuild_registry(ctx).await;
    }
    Ok(serve_first)
}

/// The realms of `aside` that left it although admin ended before it removed their line:
/// those no longer live (tombstoned) whose clean-up finished (no intent record is open) or
/// whose open intent record was written after the set-aside file and not later than now (a
/// tombstone run on the realm while it was set aside, whose clean-up recovery then finishes),
/// and those whose witness generation was written after the set-aside file and not later than
/// now (only a realm's creation and a finalise's seal write it, and a realm set aside takes
/// no op but `restore.finalise` and `realm.tombstone`). A time past now is the clock's, and
/// says nothing about either. A realm no longer live whose open intent record is older than
/// the set-aside file (the clean-up whose recovery set it aside) stays aside until
/// `realm.retry_start_up`.
fn ended_since(ctx: &Ctx, aside: &crate::set_aside::Aside) -> Vec<RealmId> {
    let Some(listed) = crate::set_aside::written_at(&ctx.paths) else {
        return Vec::new();
    };
    let live = ctx.realms.all().0;
    let witness = ctx.paths.witness_dir();
    let now = std::time::SystemTime::now();
    let mut ended = Vec::new();
    for id in aside.keys() {
        let gen = nbm_journal::witness_gen_path(&witness, id);
        let sealed = std::fs::metadata(&gen).and_then(|m| m.modified());
        let intent = nbm_journal::witness_intent_path(&witness, id).symlink_metadata();
        let open = intent.is_ok();
        let opened_since = intent
            .and_then(|m| m.modified())
            .is_ok_and(|t| t > listed && t <= now);
        if !live.contains_key(id) {
            if opened_since {
                eprintln!("admin: {id} was tombstoned after it was set aside, so it leaves the set-aside file and recovery finishes its clean-up");
            } else if open {
                continue;
            } else {
                eprintln!("admin: {id} is no longer a live realm, so it leaves the set-aside file");
            }
        } else if sealed.is_ok_and(|t| t > listed && t <= now) {
            eprintln!(
                "admin: {id} was finalised after it was set aside, so it leaves the set-aside file"
            );
        } else {
            continue;
        }
        ended.push(*id);
    }
    ended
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
        ctx.starting.note_done(&ctx.paths);
        ctx.starting.set(false);
        eprintln!("admin: start-up work on the stores is done");
    })
}

/// Test hook: start-up work waits at `point` while `run/niobiumm/admin/test-hold-<point>`
/// exists.
#[cfg(feature = "test-hooks")]
pub(crate) async fn test_hold(paths: &Paths, point: &str) {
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
    let struck = ctx.starting.struck(&key);
    let doing = Doing {
        step: key.0.clone(),
        id,
        ends: u32::from(struck),
    };
    ctx.starting.note_mark(&ctx.paths, doing)?;
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths, &format!("{step}-{id}")).await;
    let out = run().await;
    ctx.starting.note_blank(&ctx.paths, true);
    Ok(Some(out))
}

/// Migrates every store, finishes every interrupted operation, rebuilds the registry and
/// flushes every realm, each realm's step noted while it runs; realms set aside are skipped.
/// The note is emptied (created if need be) as the work starts. A failed run leaves it empty:
/// nothing is running on a realm while it is retried.
pub(crate) async fn work(ctx: &Arc<Ctx>) -> Result<RecoveryReport, NbmError> {
    ctx.starting.note_blank(&ctx.paths, false);
    let done = work_steps(ctx).await;
    if done.is_err() {
        ctx.starting.note_blank(&ctx.paths, false);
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
        let aside = ctx.starting.aside();
        ctx.pool
            .run(move || crate::registry::rebuild_logged(&reg_paths, &reg_realms, &aside))
            .await;
    }
    too_new
}

/// `realm.retry_start_up` (contract §6.23): releases every realm set aside for admin's next
/// start, whose start-up work runs it again under the note with a fresh count, as for any
/// realm. Until then the realm stays set aside in this admin: a step that ends admin then
/// ends a start, where it is counted, never the admin that serves every realm. Returns the
/// realms released.
///
/// # Errors
/// `internal` when the set-aside file can't be rewritten (nothing is released then).
pub(crate) fn retry(ctx: &Ctx) -> Result<serde_json::Value, NbmError> {
    let mut aside = lock(&ctx.starting.aside);
    let mut released = aside.clone();
    for h in released.values_mut() {
        h.retry = true;
    }
    if released != *aside {
        crate::set_aside::save(&ctx.paths, &released)?;
        *aside = released;
    }
    let ids: Vec<RealmId> = aside.keys().copied().collect();
    if !ids.is_empty() {
        eprintln!("admin: realm.retry_start_up released {ids:?}; their start-up work runs at admin's next start");
    }
    Ok(serde_json::json!({"retried": ids}))
}

//! Admin's start-up work on the stores (migrations, interrupted operations, the registry and
//! the journal flush), the note that marks it in progress, and the `starting` state reported
//! while it runs after the socket is bound.
//!
//! The note names the realm and step being worked on. A realm's start-up work that fails in
//! the process (an error) never ends admin: the realm reports what its files read as
//! (`store_not_migrated`, an unfinished operation retried, a flush retried), as at any other
//! time. When a start-up ended without a stop during one realm's step (the process killed or
//! aborted by that realm's work), the next start sets that realm aside: its start-up work, the
//! tick, recovery's retry and the flush skip it, it reports `start_up_failed`, and its ops
//! other than `restore.finalise` and `realm.tombstone` are refused. The other realms come up
//! as usual. A realm set aside stays so, across restarts of the same binary
//! (`crate::set_aside`), until it is finalised or tombstoned or another binary starts.
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::recover::RecoveryReport;
use crate::server::io_fail;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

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
    failed: Mutex<Option<String>>,
    /// Realms set aside, with the start-up step that ended admin while it worked on each.
    aside: Mutex<crate::set_aside::Aside>,
}

impl Starting {
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    pub(crate) fn set(&self, on: bool) {
        self.on.store(on, Ordering::Release);
    }

    fn set_failed(&self, why: Option<String>) {
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = why;
    }

    /// Why the last run of the start-up work failed, while it is being retried.
    #[must_use]
    pub(crate) fn failed(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn aside_map(&self) -> std::sync::MutexGuard<'_, crate::set_aside::Aside> {
        self.aside.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The start-up step that ended admin while it worked on `id`, when `id` is set aside.
    #[must_use]
    pub fn set_aside(&self, id: &RealmId) -> Option<String> {
        self.aside_map().get(id).cloned()
    }

    /// `id` is no longer set aside (it was finalised or tombstoned), for later starts too.
    pub(crate) fn release(&self, paths: &Paths, id: &RealmId) {
        let mut aside = self.aside_map();
        if aside.remove(id).is_some() {
            if let Err(e) = crate::set_aside::save(paths, &aside) {
                eprintln!("admin: {id} is no longer set aside, but a later start of this binary may set it aside again: {e}");
            }
        }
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
    } else {
        shown_state(starting, state)
    }
}

/// The realm warning of a realm set aside at start-up.
#[must_use]
pub(crate) fn aside_warning(step: &str) -> serde_json::Value {
    serde_json::json!({
        "code": "realm_start_up_failed",
        "message": format!("A start of admin ended during this realm's {step}, so the realm is set aside: it reports start_up_failed, its interrupted work is not retried, and its ops other than restore.finalise and realm.tombstone are refused. It stays so across restarts of this binary. Restore the realm from a snapshot and run restore.finalise (or tombstone it); another binary tries it again."),
    })
}

/// The refusal of an op on a realm set aside at start-up.
#[must_use]
pub(crate) fn aside_refusal(slug: &str, step: &str) -> NbmError {
    NbmError::new(
        ErrorCode::RealmNotReady,
        Some("/args/realm".into()),
        format!("Realm {slug} was set aside at start-up: a start of admin ended during its {step}, so its state is start_up_failed."),
        "Restore the realm from a snapshot and run restore.finalise, or tombstone it; another binary tries it again.",
    )
}

/// What realm reports show for a realm while start-up work runs: `starting`, whatever the
/// stores read as before the work is done.
#[must_use]
pub(crate) fn shown_state(starting: bool, state: crate::state::RealmState) -> &'static str {
    if starting {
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
            "admin is serving, but its start-up work on the stores failed and is retried every {} s; every realm reports `starting` until it succeeds. The last failure: {}",
            RETRY_EVERY.as_secs(),
            nbm_types::logtext::one_line(why, 400)
        ),
    };
    serde_json::json!({"code": "admin_starting", "message": message})
}

fn note_path(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("starting")
}

/// The note's `doing <step> <realm_id>` line: the realm and step running when it was written.
fn parse_note(text: &str) -> Option<(RealmId, String)> {
    let mut doing = None;
    for line in text.lines() {
        let mut parts = line.split(' ');
        let parsed = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("doing"), Some(step), Some(id), None) => {
                RealmId::parse(id).ok().map(|id| (id, step.to_owned()))
            }
            _ => None,
        };
        match parsed {
            Some(found) => doing = Some(found),
            None => {
                eprintln!("admin: the start-up note holds a line it can't read, ignored: {line:?}")
            }
        }
    }
    doing
}

/// Rewrites the note with the realm and step now running. Written to a new file and renamed
/// over the note, so a start that ends mid-write leaves a whole one.
fn mark(paths: &Paths, doing: Option<(&str, &RealmId)>) -> Result<(), NbmError> {
    let text = doing.map_or_else(String::new, |(step, id)| format!("doing {step} {id}\n"));
    let (note, tmp) = (note_path(paths), paths.admin_dir().join("starting.new"));
    std::fs::write(&tmp, text).map_err(|e| io_fail("cannot write", &tmp, &e))?;
    std::fs::rename(&tmp, &note).map_err(|e| io_fail("cannot rename", &note, &e))
}

/// Removes the note; one already gone is fine (the start-up work and a stop may both end it).
pub(crate) fn clear_note(paths: &Paths) {
    let note = note_path(paths);
    match std::fs::remove_file(&note) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("admin: cannot remove {}: {e}", note.display());
        }
        _ => {}
    }
}

/// Notes, in admin's own run directory, that start-up has not finished its work on the
/// stores, and returns whether this start must serve first. If the note is already there,
/// the last start-up ended before its work was done without being stopped (a store open that
/// ended the process, say), so this one binds the socket first and does that work
/// afterwards: no store can keep admin from serving. A stop during the work removes the
/// note, since an interrupted start-up is not a failed one.
///
/// It sets aside the realm the note names, and keeps aside those an earlier start of this
/// binary set aside (see the module doc).
pub(crate) fn begin(paths: &Paths, s: &Starting) -> Result<bool, NbmError> {
    let dir = paths.admin_dir();
    std::fs::create_dir_all(&dir).map_err(|e| io_fail("cannot create", &dir, &e))?;
    let mut aside = crate::set_aside::load(paths)?;
    let note = note_path(paths);
    let serve_first = match std::fs::read_to_string(&note) {
        Ok(text) => {
            if let Some((id, step)) = parse_note(&text) {
                eprintln!("admin: the last start-up ended during the {step} of {id}; that realm is set aside until it is finalised or tombstoned, or another binary starts");
                aside.insert(id, step);
                crate::set_aside::save(paths, &aside)?;
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(io_fail("cannot read", &note, &e)),
    };
    *s.aside_map() = aside;
    mark(paths, None)?;
    Ok(serve_first)
}

/// Runs the start-up work in the background with the socket bound: every realm reports
/// `starting`, and ops that need the stores are refused with `admin_starting`, until it
/// succeeds. A failed run keeps the note and is retried every [`RETRY_EVERY`], and `health`
/// says why it failed. (A panic ends the process in a release build, which leaves the note,
/// so the next start serves first.)
pub(crate) fn spawn_in_background(ctx: &Arc<Ctx>) {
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
        clear_note(&ctx.paths);
        ctx.starting.set(false);
        eprintln!("admin: start-up work on the stores is done");
    });
}

/// Test hook: start-up work waits while `run/niobiumm/admin/test-hold-start-up` exists.
#[cfg(feature = "test-hooks")]
async fn test_hold(paths: &Paths) {
    let hold = paths.admin_dir().join("test-hold-start-up");
    while hold.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Test hook: start-up work fails while `run/niobiumm/admin/test-fail-start-up` exists.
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

/// Notes that `step` of `id` is running, unless `id` is set aside (`false`: skip it).
fn enter(ctx: &Ctx, step: &str, id: &RealmId) -> Result<bool, NbmError> {
    if ctx.starting.set_aside(id).is_some() {
        return Ok(false);
    }
    mark(&ctx.paths, Some((step, id)))?;
    Ok(true)
}

/// Migrates every store, finishes every interrupted operation, rebuilds the registry and
/// flushes every realm, each realm's step noted while it runs; realms set aside are skipped.
pub(crate) async fn work(ctx: &Arc<Ctx>) -> Result<RecoveryReport, NbmError> {
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths).await;
    #[cfg(feature = "test-hooks")]
    test_fail(&ctx.paths)?;
    let ids: Vec<RealmId> = ctx.realms.all().0.keys().copied().collect();
    for id in &ids {
        if enter(ctx, "migration", id)? {
            crate::migrate_stores::migrate_realm(ctx, *id).await;
        }
    }
    let dir = ctx.paths.witness_dir();
    let open = ctx
        .pool
        .run(move || crate::recover::open_intents(&dir))
        .await?;
    let mut recovery = RecoveryReport::default();
    for id in open {
        if !enter(ctx, "recovery", &id)? {
            continue;
        }
        if let Some((op, outcome)) = crate::recover::recover_realm(ctx, id).await {
            recovery.recovered.push((id, op, outcome));
        }
    }
    mark(&ctx.paths, None)?;
    // A crash after an op's last commit step but before its registry rebuild leaves no
    // intent to trigger the rebuild, so start-up rebuilds the derived index (an empty
    // instance with no registry file keeps none). A too-new instance journal leaves the
    // registry as the only realm set admin has, so it is not rebuilt then: every realm
    // in it is marked journal_too_new instead.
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
    if !too_new {
        for id in &ids {
            if enter(ctx, "flush", id)? {
                crate::flush::log_flush(*id, crate::flush::flush_realm(ctx, *id).await);
            }
        }
    }
    mark(&ctx.paths, None)?;
    Ok(recovery)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_note_names_the_step_running() {
        let b = RealmId::parse("rlm_01jf0000000000000000000002").unwrap();
        let dir = std::env::temp_dir().join(format!("nbm-note-{}", std::process::id()));
        let paths = Paths::new(dir.clone());
        std::fs::create_dir_all(paths.admin_dir()).unwrap();
        mark(&paths, Some(("recovery", &b))).unwrap();
        let text = std::fs::read_to_string(note_path(&paths)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(parse_note(&text), Some((b, "recovery".to_owned())));
        assert_eq!(parse_note(""), None);
        assert_eq!(parse_note("garbage\n"), None);
    }
}

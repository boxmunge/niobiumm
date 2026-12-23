//! Admin's start-up work on the stores (migrations, interrupted operations, the registry and
//! the journal flush), the note that marks it in progress, and the `starting` state reported
//! while it runs after the socket is bound.
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::recover::RecoveryReport;
use nbm_types::{ErrorCode, NbmError};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// On while start-up work runs with the socket already bound. It is set before the first
/// connection is accepted and only ever cleared, so an op admitted while it is off never
/// sees it on.
#[derive(Debug, Default)]
pub struct Starting(AtomicBool);

impl Starting {
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn set(&self, on: bool) {
        self.0.store(on, Ordering::Release);
    }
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

/// The `admin_starting` instance warning of `health`.
#[must_use]
pub(crate) fn warning() -> serde_json::Value {
    serde_json::json!({
        "code": "admin_starting",
        "message": "admin is serving while it finishes its start-up work on the stores; every realm reports `starting` until it is done.",
    })
}

fn io_fail(what: &str, path: &std::path::Path, e: &std::io::Error) -> NbmError {
    NbmError::io(
        what,
        path,
        e,
        "Check the run directory is mounted and writable by admin.",
    )
}

fn note_path(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("starting")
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
pub(crate) fn begin(paths: &Paths) -> Result<bool, NbmError> {
    let dir = paths.admin_dir();
    std::fs::create_dir_all(&dir).map_err(|e| io_fail("cannot create", &dir, &e))?;
    let note = note_path(paths);
    let serve_first = match std::fs::symlink_metadata(&note) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(io_fail("cannot inspect", &note, &e)),
    };
    if !serve_first {
        std::fs::File::create(&note).map_err(|e| io_fail("cannot create", &note, &e))?;
    }
    Ok(serve_first)
}

/// Runs the start-up work in the background with the socket bound: every realm reports
/// `starting`, and ops that need the stores are refused with `admin_starting`, until it ends.
pub(crate) fn spawn_in_background(ctx: &Arc<Ctx>) {
    ctx.starting.set(true);
    let ctx = Arc::clone(ctx);
    tokio::spawn(async move {
        if let Err(e) = work(&ctx).await {
            eprintln!("admin: start-up recovery failed: {} ({})", e.message, e.fix);
        }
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

/// Migrates every store, finishes every interrupted operation, rebuilds the registry and
/// flushes every realm.
pub(crate) async fn work(ctx: &Arc<Ctx>) -> Result<RecoveryReport, NbmError> {
    #[cfg(feature = "test-hooks")]
    test_hold(&ctx.paths).await;
    crate::migrate_stores::migrate_all(ctx).await;
    let recovery = crate::recover::recover_all(ctx).await?;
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
    crate::flush::flush_all(ctx).await;
    Ok(recovery)
}

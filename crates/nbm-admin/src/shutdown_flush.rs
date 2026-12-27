//! The flush admin runs once on the way out. The control plane stops front, then admin, then
//! the signer, and gives each 30 s to exit.
//!
//! Each realm is flushed on its own, under its own lock and its own time budget, so a realm
//! that is slow, not ready or failing never keeps the others from being flushed. A realm
//! whose flush doesn't finish keeps its `witness/<realm_id>.unflushed` record: only a flush
//! that empties the outbox clears it. A realm with an open `restore.finalise` is left alone.
use crate::ctx::Ctx;
use crate::flush::{finalise_open, flush_realm, log_flush, Flush};
use crate::state::RealmState;
use nbm_types::RealmId;
use std::time::Duration;
use tokio::time::Instant;

/// One realm's budget. A flush journals what `front` staged since the last 2 s poll, which
/// normally takes milliseconds; 3 s covers a slow disk while leaving room for the others.
pub const PER_REALM: Duration = Duration::from_secs(3);

/// The whole flush's budget: well inside the 30 s the control plane gives admin to stop,
/// with time left to close the socket and exit.
pub const TOTAL: Duration = Duration::from_secs(20);

/// Flushes every `ready` realm, each within `per_realm` and all within `total`. Returns the
/// realms whose staged events may not be journaled because their flush failed, timed out or
/// was not reached, each with the reason; every one is also logged by name. A realm that
/// isn't ready is logged and left alone, as the poll does.
pub async fn shutdown_flush(
    ctx: &Ctx,
    per_realm: Duration,
    total: Duration,
) -> Vec<(RealmId, String)> {
    let (realms, instance_too_new) = ctx.realms.all();
    let started = Instant::now();
    let mut missed = Vec::new();
    for id in realms.into_keys() {
        if instance_too_new {
            // Every realm is `journal_too_new` (contract §9.1): none is ready to flush.
            log_flush(id, Ok(Flush::NotReady(RealmState::JournalTooNew)));
            continue;
        }
        // A running or open finalise owns the store until it seals, and nothing is staged
        // for it.
        let p = ctx.paths.clone();
        if ctx.finalising.lock().is_ok_and(|f| f.contains(&id))
            || ctx.pool.run(move || finalise_open(&p, &id)).await
        {
            eprintln!("admin: the final flush leaves {id} alone: its restore.finalise is open");
            continue;
        }
        let budget = per_realm.min(total.saturating_sub(started.elapsed()));
        let why = if budget.is_zero() {
            format!("not reached within {total:?}")
        } else {
            let realm_started = Instant::now();
            match tokio::time::timeout(budget, flush_realm(ctx, id)).await {
                Ok(Ok(done)) => {
                    log_flush(id, Ok(done));
                    fold(ctx, id, budget.saturating_sub(realm_started.elapsed())).await;
                    continue;
                }
                Ok(Err(e)) => e.message,
                Err(_) => format!("did not finish within {budget:?}"),
            }
        };
        eprintln!("admin: the final flush of {id} did not complete: {why}");
        missed.push((id, why));
    }
    missed
}

/// Moves every frame of a flushed realm into its main file and empties its `-wal`, now that
/// front has stopped, so the stopped store's main file stands alone. No connection folds on
/// close (`nbm_store::side_files`). Checked: a fold that doesn't finish in `budget` is
/// logged, and the frames stay in the `-wal`, where the next start reads them.
async fn fold(ctx: &Ctx, id: RealmId, budget: Duration) {
    let paths = ctx.paths.clone();
    let run = move || {
        nbm_store::within(budget, || {
            crate::wal_verdict::open_checked(&paths, &id)?.checkpoint_truncate()
        })
    };
    let folded = tokio::time::timeout(budget, async {
        let _realm = ctx.locks.lock(&id).await;
        ctx.pool.run(run).await.map_err(|e| e.to_string())
    });
    if let Err(why) = folded
        .await
        .unwrap_or_else(|_| Err(format!("not done within {budget:?}")))
    {
        eprintln!("admin: the store of {id} keeps its last changes in its -wal, which the next start reads: {why}");
    }
}

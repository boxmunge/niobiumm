//! The flush admin runs once on the way out. The control plane stops front, then admin, then
//! the signer, and gives each 30 s to exit.
//!
//! Each realm is flushed on its own, under its own lock and its own time budget, so a realm
//! that is slow, not ready or failing never keeps the others from being flushed. A realm
//! whose flush doesn't finish keeps its `witness/<realm_id>.unflushed` record: only a flush
//! that empties the outbox clears it. A realm with an open `restore.finalise` is left alone.
//!
//! Then, in a second pass, each realm whose final flush finished gets one attempt to fold
//! its `-wal` into its main file ([`fold_flushed`]), by [`FOLDS_BY`].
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

/// When the flush must be done, from the stop signal (`T0`); an export the stop waited for
/// comes out of it. `docker stop --time 30` kills admin at 30 s.
pub const FLUSH_BY: Duration = Duration::from_secs(20);

/// When the folds must be done, from the stop signal. With the runtime's 4 s for blocking
/// work still running at exit (`niobiumm` main), admin exits by 26 s in the worst case.
pub const FOLDS_BY: Duration = Duration::from_secs(22);

/// A fold starts only with this much time left before [`FOLDS_BY`], and only beside a
/// `-wal` of at most [`FOLD_MAX_WAL`]: SQLite can't stop a checkpoint part-way. The open
/// reads every frame to rebuild the `-wal` index and may check the main file (at most 2 s);
/// moving 16 MiB and syncing both files takes a slow disk (50 MB/s) well under 2 s more.
pub const FOLD_LEFT: Duration = Duration::from_secs(5);

/// The largest `-wal` folded at stop; a larger one is logged and read by the next start.
pub const FOLD_MAX_WAL: u64 = 16 << 20;

/// Flushes every `ready` realm, each within `per_realm` and all within `total`. Returns the
/// realms whose staged events may not be journaled because their flush failed, timed out or
/// was not reached, each with the reason; every one is also logged by name. A realm that
/// isn't ready is logged and left alone, as the poll does.
pub async fn shutdown_flush(
    ctx: &Ctx,
    per_realm: Duration,
    total: Duration,
    stop: Instant,
) -> Vec<(RealmId, String)> {
    let (realms, instance_too_new) = ctx.realms.all();
    let started = Instant::now();
    let after = |by: Duration| stop.checked_add(by).unwrap_or(stop);
    let total = total.min(after(FLUSH_BY).saturating_duration_since(started));
    let (mut missed, mut done) = (Vec::new(), Vec::new());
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
            match tokio::time::timeout(budget, flush_realm(ctx, id)).await {
                Ok(Ok(out)) => {
                    if matches!(out, Flush::Done) {
                        done.push(id);
                    }
                    log_flush(id, Ok(out));
                    continue;
                }
                Ok(Err(e)) => e.message,
                Err(_) => format!("did not finish within {budget:?}"),
            }
        };
        eprintln!("admin: the final flush of {id} did not complete: {why}");
        missed.push((id, why));
    }
    fold_flushed(ctx, &done, after(FOLDS_BY)).await;
    missed
}

/// Gives each realm in `ids` (its final flush finished, and front has stopped) one attempt to
/// move every frame into its main file and empty its `-wal`, so the stopped store's main file
/// stands alone; no connection folds on close (`nbm_store::side_files`). The attempt never
/// waits for front or anyone else, and none starts later than [`FOLD_LEFT`] before `by`.
/// Every realm not folded is logged by name, and returned: its frames stay in the `-wal`,
/// where the next start reads them.
pub async fn fold_flushed(ctx: &Ctx, ids: &[RealmId], by: Instant) -> Vec<RealmId> {
    let mut kept = Vec::new();
    for &id in ids {
        let left = by.saturating_duration_since(Instant::now());
        let wal = ctx.paths.stores_dir().join(format!("{id}.sqlite-wal"));
        let len = std::fs::symlink_metadata(&wal).map_or(0, |m| m.len());
        let why = if left < FOLD_LEFT || len > FOLD_MAX_WAL {
            format!(
                "not folded ({len}-byte -wal, {} ms left before admin exits)",
                left.as_millis()
            )
        } else {
            let paths = ctx.paths.clone();
            let fold = move || {
                nbm_store::within(left, || {
                    crate::wal_verdict::open_checked(&paths, &id)?.fold_without_waiting()
                })
            };
            let tried = tokio::time::timeout(left, async {
                let _realm = ctx.locks.lock(&id).await;
                ctx.pool.run(fold).await
            });
            match tried.await {
                Ok(Ok(())) => continue,
                Ok(Err(e)) => e.to_string(),
                Err(_) => "not done in the time left".to_owned(),
            }
        };
        eprintln!("admin: warning: the store of {id} keeps its last changes in its -wal, which the next start reads: {why}");
        kept.push(id);
    }
    kept
}

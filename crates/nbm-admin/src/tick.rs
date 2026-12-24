//! The maintenance tick (spec §2.6): every ten minutes, for each realm, in this order:
//! retry an unfinished intent, flush the journal, then (for a `ready` realm) retire, prune
//! and rotate keys and check keys and the journal head; and, once, check the registry and
//! scan for stray stores. Every run is idempotent. The realm's other checks (signable
//! admins, pending lines) are derived by `health` from the store each time it is asked.
//!
//! Not here: keeping a `next` key (a `ready` realm always has one, and every rotation makes
//! a new one).
use crate::ctx::Ctx;
use crate::flush::{flush_realm, log_flush, Flush};
use crate::ops::health::keys_consistent;
use crate::recover::{recover_realm, Outcome};
use crate::registry;
use crate::state::{inspect, RealmState};
use crate::tick_keys;
use nbm_store::purge::{purge_expired, Purged};
use nbm_types::{NbmError, RealmId};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// How often the tick runs.
pub const TICK_EVERY: Duration = Duration::from_secs(600);

/// How often admin retries an unfinished intent between ticks.
pub const RECOVERY_RETRY_EVERY: Duration = Duration::from_secs(60);

/// An intent record younger than this may belong to an op still running (its own lock
/// holds it); the retry leaves it to that op.
const RECOVERY_RETRY_MIN_AGE: Duration = Duration::from_secs(30);

/// What one run found and did.
#[derive(Debug, Default)]
pub struct TickReport {
    /// Realms whose unfinished intent this run finished (or discarded).
    pub recovered: Vec<RealmId>,
    /// Realms whose store failed its check and went to `awaiting_finalise` now.
    pub refused: Vec<RealmId>,
    pub rotated: Vec<RealmId>,
    /// Keys retired (and their private keys deleted), per realm.
    pub retired: Vec<(RealmId, Vec<String>)>,
    /// Rows purged, per realm that had any (store only, not journaled).
    pub purged: Vec<(RealmId, Purged)>,
    /// Realms whose configuration lost retired keys.
    pub pruned: Vec<RealmId>,
    /// Realms whose configuration and signer disagree about the unretired keys.
    pub keys_inconsistent: Vec<RealmId>,
    /// Realms whose journal doesn't reach their witness head.
    pub journal_head_bad: Vec<RealmId>,
    pub unknown_stores: Vec<String>,
    pub registry_rebuilt: bool,
    /// Steps that failed, with why; each is retried on the next run.
    pub failures: Vec<(RealmId, String)>,
}

fn fail<T>(
    report: &mut TickReport,
    id: RealmId,
    step: &str,
    r: Result<T, nbm_types::NbmError>,
) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!(
                "admin: tick: {step} of {id} failed: {} ({})",
                e.message, e.fix
            );
            report.failures.push((id, format!("{step}: {}", e.message)));
            None
        }
    }
}

async fn realm(ctx: &Ctx, id: RealmId, report: &mut TickReport) {
    if ctx.starting.set_aside(&id).is_some() {
        return;
    }
    match recover_realm(ctx, id).await {
        Some((_, Outcome::RolledForward | Outcome::Discarded)) => report.recovered.push(id),
        Some((op, Outcome::Unresolved(e) | Outcome::Refused(e))) => {
            report.failures.push((id, format!("{op}: {}", e.message)));
        }
        None => {}
    }
    match flush_realm(ctx, id).await {
        Ok(Flush::Refused) => report.refused.push(id),
        other => log_flush(id, other),
    }
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    let found = ctx
        .pool
        .run_read(move || inspect(&paths, &id, false, now))
        .await;
    if found.state != RealmState::Ready {
        return;
    }
    if found.journal_head_ok == Some(false) {
        eprintln!("admin: tick: the journal of {id} does not reach its witness head");
        report.journal_head_bad.push(id);
        return;
    }
    if found.intent_open {
        // Recovery's retry (above) reports why; every op would only be refused meanwhile.
        return;
    }
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    let purge = ctx
        .pool
        .run(move || -> Result<Purged, NbmError> {
            nbm_store::within(nbm_store::ADMIN_STATEMENT_LIMIT, || {
                let mut store = crate::wal_verdict::open_checked(&paths, &id)?;
                Ok(store.write_tx(|tx| purge_expired(tx, now))?)
            })
        })
        .await;
    if let Some(p) = fail(report, id, "purge", purge).filter(|p| *p != Purged::default()) {
        report.purged.push((id, p));
    }
    if let Some(done) = fail(
        report,
        id,
        "key retirement",
        tick_keys::retire(ctx, id).await,
    ) {
        if !done.is_empty() {
            report.retired.push((id, done));
        }
    }
    if fail(report, id, "key pruning", tick_keys::prune(ctx, id).await) == Some(true) {
        report.pruned.push(id);
    }
    if fail(report, id, "key rotation", tick_keys::rotate(ctx, id).await) == Some(true) {
        report.rotated.push(id);
    }
    let paths = ctx.paths.clone();
    let config = ctx
        .pool
        .run(move || nbm_store::read_config(&paths.config(&id), &id))
        .await;
    if let Some(cfg) = fail(report, id, "reading the configuration", config) {
        if keys_consistent(ctx, id, &cfg).await == Some(false) {
            eprintln!("admin: tick: the keys of {id} differ from the signer's; nothing is changed");
            report.keys_inconsistent.push(id);
        }
    }
}

/// The most stray names the tick remembers.
const MEMORY_MAX: usize = 256;

/// What the tick remembers between runs, so a standing condition is logged once.
#[derive(Default)]
pub struct TickMemory {
    unknown_stores: BTreeSet<String>,
}

/// Retries the unfinished intents of realms that are no longer live (a tombstone whose
/// signer step or clean-up failed), so they finish without a restart.
async fn retry_ended(
    ctx: &Ctx,
    live: &std::collections::BTreeMap<RealmId, nbm_journal::RealmEntry>,
    report: &mut TickReport,
) {
    let dir = ctx.paths.witness_dir();
    let ids = match ctx
        .pool
        .run(move || crate::recover::open_intents(&dir))
        .await
    {
        Ok(ids) => ids,
        Err(e) => {
            eprintln!("admin: tick: the open intents could not be listed: {e}");
            return;
        }
    };
    for id in ids.into_iter().filter(|id| !live.contains_key(id)) {
        match recover_realm(ctx, id).await {
            Some((_, Outcome::RolledForward | Outcome::Discarded)) => report.recovered.push(id),
            Some((op, Outcome::Unresolved(e) | Outcome::Refused(e))) => {
                report.failures.push((id, format!("{op}: {}", e.message)));
            }
            None => {}
        }
    }
}

/// One run of the tick over every known realm, with no memory of earlier runs.
pub async fn run_tick_once(ctx: &Ctx) -> TickReport {
    run_tick(ctx, &mut TickMemory::default()).await
}

/// One run of the tick; a stray store is logged the first time `memory` sees it.
pub async fn run_tick(ctx: &Ctx, memory: &mut TickMemory) -> TickReport {
    let mut report = TickReport::default();
    let (realms, too_new) = ctx.realms.all();
    if too_new {
        eprintln!("admin: tick: the instance journal is too new; nothing is done");
        return report;
    }
    for id in realms.keys() {
        realm(ctx, *id, &mut report).await;
    }
    retry_ended(ctx, &realms, &mut report).await;
    let paths = ctx.paths.clone();
    let known: BTreeSet<String> = realms.keys().map(ToString::to_string).collect();
    // Under the configuration lock and from the realm set as it is now, so a rebuild by an
    // op that ran during this tick is never replaced with an older one.
    // A failed rebuild still marks the realms held aside in the previous registry; while even
    // that fails, `health` says front may serve them.
    let rebuilt = {
        let _config = ctx.config_lock.lock().await;
        let (p, r, a) = (paths.clone(), ctx.realms.all().0, ctx.starting.aside());
        ctx.pool
            .run(move || match registry::refresh(&p, &r, &a) {
                Ok(changed) => (Some(changed), None),
                Err(e) => {
                    eprintln!(
                        "admin: tick: the registry was not rebuilt, the previous one is kept: {e}"
                    );
                    (None, registry::mark_aside_after(&p, &a, &e))
                }
            })
            .await
    };
    report.registry_rebuilt = rebuilt.0.unwrap_or(false);
    ctx.starting.set_registry_stale(rebuilt.1);
    let found = ctx
        .pool
        .run(move || crate::stray_stores::scan(&paths, &known))
        .await;
    if memory.unknown_stores.len() > MEMORY_MAX {
        // Bounded: past this, a standing stray name may be logged again.
        memory.unknown_stores.clear();
    }
    for name in &found.names {
        if memory.unknown_stores.insert(name.clone()) {
            eprintln!(
                "admin: tick: {name} in the data directory belongs to no known realm; ignored"
            );
        }
    }
    if found.more > 0 || found.incomplete {
        eprintln!(
            "admin: tick: more files in the data directory belong to no known realm ({} beyond those named)",
            found.more
        );
    }
    report.unknown_stores = found.names;
    report
}

/// Runs the tick every `every`, the first time one interval from now.
pub fn spawn_tick(ctx: Arc<Ctx>, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now()
                .checked_add(every)
                .unwrap_or_else(tokio::time::Instant::now),
            every,
        );
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut memory = TickMemory::default();
        loop {
            ticker.tick().await;
            run_tick(&ctx, &mut memory).await;
        }
    })
}

/// The most retry passes a realm whose retries keep failing the same way sits out in a row:
/// with passes a minute apart, it is still retried about every ten minutes, as the tick does.
const RETRY_MOST_SKIPPED: u32 = 9;

/// Per-realm back-off for the recovery retry. Each time a realm's retry fails with the same
/// error as the time before, it sits out twice as many passes (1, 3, 7, then
/// [`RETRY_MOST_SKIPPED`]), so a recovery stuck on, say, an unreachable signer doesn't take
/// the configuration lock, and hold up every config op, every minute. Any other outcome
/// ends the back-off.
#[derive(Debug, Default)]
pub struct RetryBackoff(HashMap<RealmId, Waiting>);

#[derive(Debug)]
struct Waiting {
    why: String,
    repeats: u32,
    skip: u32,
}

impl RetryBackoff {
    /// Whether this pass retries `id`; a realm sitting out uses up one pass.
    fn due(&mut self, id: RealmId) -> bool {
        match self.0.get_mut(&id) {
            Some(w) if w.skip > 0 => {
                w.skip = w.skip.saturating_sub(1);
                false
            }
            _ => true,
        }
    }

    fn record(&mut self, id: RealmId, failed: Option<&str>) {
        let Some(why) = failed else {
            self.0.remove(&id);
            return;
        };
        let repeats = match self.0.get(&id) {
            Some(w) if w.why == why => w.repeats.saturating_add(1),
            _ => 0,
        };
        let skip = 1u32
            .checked_shl(repeats)
            .map_or(RETRY_MOST_SKIPPED, |n| n.saturating_sub(1))
            .min(RETRY_MOST_SKIPPED);
        self.0.insert(
            id,
            Waiting {
                why: why.to_owned(),
                repeats,
                skip,
            },
        );
    }
}

/// Retries, every `every`, each realm's intent record older than a running op could leave,
/// so an interrupted op is finished within about a minute rather than at the next tick.
/// [`recover_realm`] takes the realm's lock, so it never races an op that is running.
pub fn spawn_recovery_retry(ctx: Arc<Ctx>, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now()
                .checked_add(every)
                .unwrap_or_else(tokio::time::Instant::now),
            every,
        );
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut backoff = RetryBackoff::default();
        loop {
            ticker.tick().await;
            retry_stale_intents(&ctx, &mut backoff).await;
        }
    })
}

/// One retry pass: realms whose record has stood for [`RECOVERY_RETRY_MIN_AGE`] or more and
/// that `backoff` doesn't hold back.
pub async fn retry_stale_intents(ctx: &Ctx, backoff: &mut RetryBackoff) {
    let dir = ctx.paths.witness_dir();
    let stale = ctx
        .pool
        .run(move || -> Result<Vec<RealmId>, NbmError> {
            let ids = crate::recover::open_intents(&dir)?;
            Ok(ids
                .into_iter()
                .filter(|id| {
                    std::fs::symlink_metadata(nbm_journal::witness_intent_path(&dir, id))
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age >= RECOVERY_RETRY_MIN_AGE)
                })
                .collect())
        })
        .await;
    match stale {
        Ok(ids) => {
            for id in ids {
                if !backoff.due(id) {
                    continue;
                }
                // Its own log says what happened; the tick reports it as well.
                let failed = match recover_realm(ctx, id).await {
                    Some((_, Outcome::Unresolved(e))) => Some(e.message),
                    _ => None,
                };
                backoff.record(id, failed.as_deref());
            }
        }
        Err(e) => eprintln!("admin: the open intents could not be listed: {}", e.message),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_same_failure_sits_out_more_passes_and_any_other_outcome_ends_it() {
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let mut b = RetryBackoff::default();
        let passes_until_due = |b: &mut RetryBackoff| (0..20).take_while(|_| !b.due(id)).count();
        b.record(id, Some("signer unreachable"));
        assert_eq!(passes_until_due(&mut b), 0);
        for want in [1, 3, 7, 9, 9] {
            b.record(id, Some("signer unreachable"));
            assert_eq!(passes_until_due(&mut b), want);
        }
        b.record(id, Some("another failure"));
        assert_eq!(passes_until_due(&mut b), 0);
        b.record(id, Some("another failure"));
        b.record(id, None);
        assert_eq!(passes_until_due(&mut b), 0);
    }
}

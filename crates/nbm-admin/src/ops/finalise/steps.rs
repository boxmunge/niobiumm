//! Finalise steps 5–11: the one driver, from the step the intent records to the
//! reply. Each step is recorded after its effect, and its fault point follows the record.
use super::replay::{replay, walk, Pass1, Plan};
use super::seal::{seal, summary};
use super::{
    bad_intent, go_on, journal_changed, members, members_changed, pool, refuse, remove_rec, run,
    stamp_state, state_of, stopping, store_changed, to_value, write_rec, FinaliseState, Step,
    ZERO_HEAD,
};
use crate::ctx::Ctx;
use crate::fault_point;
use crate::migrate_stores::migrate_store;
use crate::ops::apply::unsigned_now;
use crate::ops::commit_op::internal;
use crate::ops::keys_rotate::key;
use crate::ops::signer_ops::{generate_key, key_list};
use crate::paths::Paths;
use crate::recover::forward::{redo_keys, witness_io};
use crate::recover::Fail;
use crate::state::{inspect, RealmState};
use crate::timefmt::rfc3339;
use nbm_journal::{reanchor, write_head, Anchor, History, IntentRecord, JournalError, RealmEntry};
use nbm_proto::SignerRequest;
use nbm_store::witness::{head_from_value, hex32};
use nbm_store::Head;
use nbm_store::{content, meta, restore, KeyState, RealmConfig, StoreError, STORE_SCHEMA};
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::{json, Value};
use std::sync::Arc;

/// Records `step` once its effect is done, then passes its fault point.
async fn record(
    ctx: &Ctx,
    id: RealmId,
    rec: &mut IntentRecord,
    st: &FinaliseState,
    step: Step,
) -> Result<(), NbmError> {
    stamp_state(rec, st, step)?;
    let r = rec.clone();
    pool(ctx, move |p| write_rec(p, &id, &r)).await?;
    fault_point!(&format!("finalise.{}", step.as_str()));
    Ok(())
}

/// The replay plan the intent recorded.
fn plan(st: &FinaliseState) -> Result<Plan, NbmError> {
    let head = |v: &Value| head_from_value(v).ok_or_else(|| bad_intent("start"));
    let start = st.start.as_ref().map(head).transpose()?;
    Ok(Plan {
        start,
        until: st.until,
    })
}

/// Where a run goes on from the recorded `step`, given the store's `restore_epoch`. Steps 6–7 commit the recorded epoch with the reset and the replay, and record
/// `replayed` with the counts inside that transaction. So the epoch decides at every step
/// up to `replayed`: without it they never committed and run again; with it they did, and
/// are never recounted (an earlier step without recorded counts can't go on).
fn resume_point(
    step: Step,
    store_epoch: Option<i64>,
    st: &FinaliseState,
) -> Result<Step, NbmError> {
    let committed = store_epoch == Some(st.restore_epoch);
    match step {
        // Migration is idempotent, so a store put back meanwhile is migrated again.
        s if s <= Step::Replayed && !committed => Ok(Step::Checked),
        s if s < Step::Replayed && committed => {
            if st.counts.is_none() || st.sessions_ended.is_none() {
                return Err(internal(
                    format!("the store was reset at {} but the finalise intent at {} holds no counts", st.restore_epoch, s.as_str()),
                    "Restore the snapshot again and run restore.finalise; the counts can't be rebuilt.",
                ));
            }
            Ok(Step::Replayed)
        }
        s => Ok(s),
    }
}

/// Ends the finalise: the intent goes, and `f` says why. Never on a stop: whatever failed
/// then may be the stop itself, so the intent stays for the next call.
async fn end(ctx: &Ctx, id: RealmId, f: Fail) -> Fail {
    if ctx.exports.stopping() {
        return Fail::Retry(stopping());
    }
    match pool(ctx, move |p| remove_rec(p, &id)).await {
        Ok(()) => f,
        Err(e) => Fail::Retry(e),
    }
}

/// Every `drive` entry; the finalise ends (its intent goes) unless it may go on. On a
/// resume (not `checked_now`) before `anchored`, the journal must still end where checks 1–2
/// verified it; up to `replayed` the store passes check 2's store half again, since raw
/// copies share a generation. Always: the store is the one checks 1–3 passed (its
/// generation) and, past `replayed`, the one steps 6–7 reset (its epoch). On a resume, staged
/// changes that may not be journaled (`unflushed`) are refused as check 3 refuses them unless
/// the intent records `accept_journal_gap`; the intent is kept for that answer.
/// Returns the store's epoch, and whether such changes are pending.
async fn bound(
    ctx: &Ctx,
    id: RealmId,
    slug: &str,
    rec: &IntentRecord,
    st: &FinaliseState,
    recorded: Step,
    checked_now: bool,
) -> Result<(Option<i64>, bool), Fail> {
    // From `keys_set`, a planned re-anchor pins the head itself: it sets aside only a file
    // that ends at the recorded link, `head_before` (and may have done so already).
    let journal = recorded < Step::KeysSet || recorded == Step::KeysSet && st.anchor.is_none();
    let (want, s) = (rec.head_before, slug.to_owned());
    let (generation, epoch) = (st.store_generation.clone(), st.restore_epoch);
    let (st, accept) = (st.clone(), super::resume::recorded(rec)?.accept_journal_gap);
    let verdict = run(ctx, move |p| {
        if !checked_now && journal {
            let head = match History::open(&p.journal_dir(), &id) {
                Ok(h) => Some(h.map_or(ZERO_HEAD, |h| h.head())),
                Err(e @ (JournalError::Io { .. } | JournalError::Locked { .. })) => {
                    return Err(Fail::Retry(e.into()))
                }
                Err(_) => None,
            };
            if head != Some(want) {
                return Err(Fail::Tamper(journal_changed(
                    &s,
                    "it no longer ends where restore.finalise checked it.",
                )));
            }
        }
        if !checked_now && recorded <= Step::Replayed {
            super::own_frames::take_own_frames(p, &id, &st)?;
            match super::checks::store_meta(p, &id, &s) {
                Err(e) if e.code == ErrorCode::Conflict => return Err(Fail::Ended(e)),
                r => drop(r?),
            }
        }
        let store = crate::wal_verdict::open_checked(p, &id)?;
        let (m, now) = store.read_tx(|tx| Ok((meta::get(tx)?, content::member_digest(tx)?)))?;
        let epoch_ok = recorded <= Step::Replayed || m.restore_epoch == Some(epoch);
        if hex32(&m.data_generation) != generation || !epoch_ok {
            return Err(Fail::Ended(store_changed(&s)));
        }
        // Once steps 6–7 committed, the store holds the member rows they left, or it changed.
        if m.restore_epoch == Some(epoch) {
            let left = members::read(p, &id)?.replayed;
            if left != Some((epoch, now)) {
                return Err(Fail::Ended(members_changed(&s)));
            }
        }
        let unflushed = !checked_now && crate::unflushed::pending(p, &id);
        if unflushed && !accept {
            let space = super::checks::flush_stopped(p);
            return Err(Fail::Retry(super::checks::unflushed_refusal(&s, space)));
        }
        Ok((m.restore_epoch, unflushed))
    });
    match verdict.await {
        Err(f @ (Fail::Tamper(_) | Fail::Ended(_))) => Err(end(ctx, id, f).await),
        v => v,
    }
}

const REV_FIX: &str =
    "Inspect the realm journal's realm.applied lines; admin never writes a revision this large.";

/// Step 5: a restored older store reaches this binary's schema, each migration
/// atomic, and is checkpointed so none of its frames outlive the step (a put-back store's
/// `-wal` holds nothing of its own before the seal). `Ok(Err)` is a failed migration: the
/// store stays at its older schema.
fn migrate(p: &Paths, id: &RealmId, slug: &str) -> Result<Result<(), NbmError>, NbmError> {
    let mut store = crate::wal_verdict::open_checked(p, id)?;
    let migrated = migrate_store(&mut store);
    let checkpoint = store.checkpoint_truncate();
    if migrated.is_ok() {
        checkpoint?;
    } else if let Err(e) = checkpoint {
        eprintln!(
            "admin: restore.finalise of {slug}: no checkpoint after the failed migration: {e}"
        );
    }
    Ok(migrated.map(drop).map_err(|e| {
        eprintln!("admin: restore.finalise of {slug}: the migration failed: {e}");
        refuse(
            ErrorCode::RealmNotReady,
            "/args/realm",
            format!("The restored store of {slug} could not be migrated to schema {STORE_SCHEMA}: {e}."),
            "The store is unchanged. Check admin's log, then retry restore.finalise, or restore a snapshot taken by this version.",
        )
    }))
}

/// Steps 6–7 in one store transaction: on a store that still holds the member rows check 2
/// read, the reset, the replay, the member digest they leave and the intent at `replayed`
/// with the counts, written before the commit, then a checkpoint, as in step 5. A replay
/// error comes back as it is and nothing commits; other member rows are `snapshot_changed`.
/// Returns the last `realm.applied` configuration.
fn reset_and_replay(
    p: &Paths,
    id: &RealmId,
    slug: &str,
    mut rec: IntentRecord,
    mut st: FinaliseState,
) -> Result<(IntentRecord, FinaliseState, Option<Value>), NbmError> {
    let checked = members::read(p, id)?.checked;
    let plan = plan(&st)?;
    // Replay's pass 1 is the pass that opens (and verifies) the history.
    let mut pass1 = Pass1::default();
    let history = History::open_with(&p.journal_dir(), id, None, |_, l| pass1.visit(&plan, l))?;
    let mut store = crate::wal_verdict::open_checked(p, id)?;
    let f = store.write_tx(|tx| {
        if checked.is_none() || checked != Some(content::member_digest(tx)?) {
            return Err(StoreError::Refused(members_changed(slug)));
        }
        let ended = restore::reset_runtime(tx, st.restore_epoch)?;
        let run = || -> Result<Option<Value>, NbmError> {
            let r = walk(history.as_ref(), pass1, &plan, Some(tx))?;
            let over = || internal(format!("revision {} overflows", r.max_revision), REV_FIX);
            st.revision = Some(r.max_revision.checked_add(1).ok_or_else(over)?);
            let journal = r.final_config.is_some();
            st.configuration = Some(if journal { "journal" } else { "requires_apply" }.into());
            (st.sessions_ended, st.counts) = (Some(ended), Some(r.counts));
            st.rejected = r.rejected_now;
            let left = content::member_digest(tx)?;
            members::record_replayed(p, id, st.restore_epoch, &left)?;
            stamp_state(&mut rec, &st, Step::Replayed)?;
            write_rec(p, id, &rec)?;
            Ok(r.final_config)
        };
        // `Refused` carries the error out unchanged; the transaction rolls back.
        run().map_err(StoreError::Refused)
    })?;
    store.checkpoint_truncate()?;
    Ok((rec, st, f))
}

/// Step 8's configuration, without keys, once no other realm holds its hosts. `fresh` is the
/// last `realm.applied` from this call's steps 6–7; a resume reads it from a store-free pass,
/// whose counts are never used.
async fn base_config(
    ctx: &Ctx,
    id: RealmId,
    st: &FinaliseState,
    entry: &RealmEntry,
    fresh: Option<Option<Value>>,
) -> Result<RealmConfig, Fail> {
    let final_config = match fresh {
        Some(f) => f,
        None => {
            let plan = plan(st)?;
            pool(ctx, move |p| {
                let h = History::open(&p.journal_dir(), &id)?;
                Ok(replay(h.as_ref(), &plan, None)?.final_config)
            })
            .await?
        }
    };
    let revision = st.revision.ok_or_else(|| bad_intent("revision"))?;
    let cfg = super::rebuild::rebuild(final_config.as_ref(), entry, id, revision)?;
    let (realms, paths) = (ctx.realms.all().0, ctx.paths.clone());
    let checked = ctx
        .pool
        .run(move || super::hosts::check_hosts(&paths, &realms, &cfg).map(|()| cfg))
        .await;
    if let Err(Fail::Parked(why)) = &checked {
        ctx.parked.park(id, why.clone());
    }
    checked
}

/// Step 10: the re-anchor, if planned, then the witness head = the journal head
/// (for `complete` too: a rebuilt box has no witness head for the seal to extend). The
/// journal is the one checks 1–2 verified, ending at `verified` (`head_before`): `bound`
/// checked that on this run's entry, so without a re-anchor that is the head, and the
/// seal's commit refuses a journal that no longer extends it.
fn anchor(p: &Paths, id: &RealmId, plan: Option<&Value>, verified: Head) -> Result<(), NbmError> {
    let head = match plan {
        Some(v) => {
            let a = Anchor::from_value(v).map_err(|_| bad_intent("anchor"))?;
            reanchor(&p.journal_dir(), id, &a)?
        }
        None => verified,
    };
    let dir = p.witness_dir();
    write_head(&dir, id, head).map_err(|e| witness_io(&dir, &e))
}

/// The reply, from the sealed realm as `inspect` reads it.
pub(super) fn reply(
    p: &Paths,
    id: &RealmId,
    st: &FinaliseState,
    target: &RealmConfig,
    now: i64,
) -> Result<Value, NbmError> {
    let found = inspect(p, id, false, now);
    let stats = found.stats.filter(|_| found.state == RealmState::Ready);
    let stats = stats.ok_or_else(|| {
        internal(
            format!(
                "realm {id} was finalised but reads as {}",
                found.state.as_str()
            ),
            "Check realm.status and admin's log.",
        )
    })?;
    let active = target.keys.iter().find(|k| k.state == KeyState::Active);
    let mut out = summary(st, target)?;
    let extra = json!({
        "realm_id": id,
        "restore_epoch": rfc3339(st.restore_epoch)?,
        "realm_admins_signable": stats.realm_admins_signable,
        "brand_assets_missing": found.missing_assets,
        "active_kid": active.ok_or_else(|| internal(format!("the configuration of {id} has no active key"), "Report this as a bug."))?.kid,
    });
    if let (Some(o), Value::Object(e)) = (out.as_object_mut(), extra) {
        o.extend(e);
    }
    Ok(out)
}

/// Runs the step table from `rec.step` to the reply.
///
/// # Errors
/// As [`drive`]'s.
pub(crate) async fn run_steps(
    ctx: &Ctx,
    id: RealmId,
    slug: &str,
    rec: IntentRecord,
) -> Result<Value, NbmError> {
    let (st, target) = drive(ctx, id, slug, rec, true)
        .await
        .map_err(Fail::into_error)?;
    let now = ctx.clock.now();
    pool(ctx, move |p| reply(p, &id, &st, &target, now)).await
}

/// Runs the step table from `rec.step` to the sealed realm, its intent removed: the only
/// driver, for a fresh call and a resume alike. The caller holds the configuration lock and
/// the realm lock.
///
/// # Errors
/// A step's failure: `Retry`, the intent stays for a resume; `Ended`, a failed migration
/// or a store put back removed it.
pub(super) async fn drive(
    ctx: &Ctx,
    id: RealmId,
    slug: &str,
    mut rec: IntentRecord,
    checked_now: bool,
) -> Result<(FinaliseState, RealmConfig), Fail> {
    let mut st = state_of(&rec)?;
    let recorded = Step::parse(&rec.step).ok_or_else(|| bad_intent("step"))?;
    let (epoch, unflushed) = bound(ctx, id, slug, &rec, &st, recorded, checked_now).await?;
    // Accepted unflushed changes are a gap, as a fresh call records them.
    if unflushed && st.mode == super::checks::Mode::Complete {
        st.mode = super::checks::Mode::Gap;
    }
    let step = resume_point(recorded, epoch, &st)?;
    if step == Step::Checked {
        go_on(ctx)?;
        let s = slug.to_owned();
        if let Err(e) = pool(ctx, move |p| migrate(p, &id, &s)).await? {
            // On every path a failed migration ends this finalise; the store is unchanged.
            return Err(end(ctx, id, Fail::Ended(e)).await);
        }
        record(ctx, id, &mut rec, &st, Step::Migrated).await?;
    }
    let mut fresh = None;
    if step <= Step::Migrated {
        go_on(ctx)?;
        let s = slug.to_owned();
        let (r, s, f) = match pool(ctx, move |p| reset_and_replay(p, &id, &s, rec, st)).await {
            // The store is unchanged; this finalise can't place it.
            Err(e) if e.code == ErrorCode::SnapshotChanged => {
                return Err(end(ctx, id, Fail::Ended(e)).await)
            }
            r => r?,
        };
        (rec, st, fresh) = (r, s, Some(f));
        fault_point!("finalise.replayed");
    }
    let (realms, _) = ctx.realms.all();
    let entry = realms.get(&id).ok_or_else(|| {
        internal(
            format!("realm {id} is not in the instance journal"),
            "Report this as a bug.",
        )
    })?;
    let mut base = None;
    if step <= Step::KeysMade {
        // The replay, or the wait before a resume, may outlast the signer's idle connection.
        ctx.signer.call(SignerRequest::Ping {}).await?;
    }
    go_on(ctx)?;
    if step <= Step::Replayed {
        let cfg = base_config(ctx, id, &st, entry, fresh).await?;
        let issuer = cfg.realm.issuer.clone();
        let register = SignerRequest::RealmRegister {
            realm_id: id,
            issuer,
        };
        ctx.signer.call(register).await?;
        let held = key_list(ctx, id).await?.len();
        st.keys_retired = Some(u64::try_from(held).map_err(|_| bad_intent("keys"))?);
        record(ctx, id, &mut rec, &st, Step::KeysListed).await?;
        base = Some(cfg);
    }
    if step <= Step::KeysListed {
        let mut target = match base {
            Some(c) => c,
            None => base_config(ctx, id, &st, entry, None).await?,
        };
        let (active, next) = (generate_key(ctx, id).await?, generate_key(ctx, id).await?);
        let now = unsigned_now(ctx.clock.now())?;
        target.keys = vec![
            key(active, KeyState::Active, now),
            key(next, KeyState::Next, now),
        ];
        rec.kids = target.keys.iter().map(|k| k.kid.clone()).collect();
        rec.target_config = Some(to_value(&target)?);
        record(ctx, id, &mut rec, &st, Step::KeysMade).await?;
    }
    let target: RealmConfig = rec
        .target_config
        .clone()
        .and_then(|v| serde_json::from_value(v).ok())
        .filter(|c: &RealmConfig| c.realm.realm_id == id)
        .ok_or_else(|| bad_intent("target configuration"))?;
    if step <= Step::KeysMade {
        redo_keys(ctx, &target).await?;
        record(ctx, id, &mut rec, &st, Step::KeysSet).await?;
    }
    go_on(ctx)?;
    if step <= Step::KeysSet {
        let (plan, verified) = (st.anchor.clone(), rec.head_before);
        pool(ctx, move |p| anchor(p, &id, plan.as_ref(), verified)).await?;
        record(ctx, id, &mut rec, &st, Step::Anchored).await?;
    }
    bound(ctx, id, slug, &rec, &st, Step::Anchored, true).await?;
    go_on(ctx)?;
    let (clock, slug, aside) = (
        Arc::clone(&ctx.clock),
        slug.to_owned(),
        ctx.starting.aside(),
    );
    run(ctx, move |p| {
        seal(p, &*clock, &id, &slug, &rec, &st, &target)?;
        crate::registry::rebuild_logged(p, &realms, &aside);
        remove_rec(p, &id)?;
        Ok((st, target))
    })
    .await
}

#[cfg(test)]
#[path = "steps_tests.rs"]
mod tests;

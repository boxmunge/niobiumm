//! `realm.tombstone` (contract §6.9, spec §10 "Tombstoning"). The tombstone in
//! `instance.jsonl` is the commit point; front stops serving the realm ([`cut_off`]) just
//! before it, once the intent's step says so (`cut_off`), and everything after it is clean-up
//! that start-up recovery repeats if admin stops part-way. A stop between the two leaves the
//! realm offline and not tombstoned: recovery cuts it off again and parks the intent, and
//! running `realm.tombstone` again finishes it. The realm journal is kept.
use super::apply::Requester;
use super::commit_op::{write_open_intent, OpenIntent};
use super::realm_op::{hold_config_retiring, no_open_intent};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::paths::Paths;
use crate::timefmt::rfc3339;
use nbm_journal::{
    remove_intent, witness_gen_path, witness_head_path, Actor, RealmEntry, ZERO_HASH,
};
use nbm_proto::SignerRequest;
use nbm_store::witness::head_to_value;
use nbm_store::{assets, Head};
use nbm_types::{ErrorCode, NbmError, RealmId, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    confirm: RealmSlug,
}

pub async fn realm_tombstone(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    if a.confirm != a.realm {
        return Err(NbmError::new(
            ErrorCode::InvalidValue,
            Some("/args/confirm".into()),
            format!("`confirm` is `{}`, not `{}`.", a.confirm, a.realm),
            "Repeat the realm name in `confirm` to tombstone it; this can't be undone.",
        ));
    }
    let held = hold_config_retiring(ctx, &a.realm).await?;
    let (id, paths, off) = (held.id, ctx.paths.clone(), held.cut_off);
    let who = Requester::of(req);
    let now = ctx.clock.now();
    let (p, args) = (paths.clone(), req.args.clone());
    // Placeholder: a tombstone commits no realm journal lines, so there is no real
    // `head_before`; recovery must not read this seq-0 head as one.
    let write = move |p: &Paths, step: &str| {
        let genesis = Head {
            seq: 0,
            hash: ZERO_HASH,
        };
        let intent = OpenIntent {
            op: "realm.tombstone",
            args: &args,
            target: None,
            head_before: genesis,
            kids: Vec::new(),
            step,
        };
        write_open_intent(p, &id, intent)
    };
    let w = write.clone();
    // A realm an earlier run cut off keeps that run's record (step `cut_off`), written over in
    // place: a stop or refusal now leaves it offline and waiting, never undone into a realm
    // with nothing to serve, and never without a record.
    let intent = ctx
        .pool
        .run(move || -> Result<(), NbmError> {
            if !off {
                no_open_intent(&p, &id, &id.to_string())?;
            }
            w(&p, if off { "cut_off" } else { "intent" })
        })
        .await;
    match intent {
        Ok(()) => {}
        Err(e) if off => return Err(park_offline(ctx, id, e)),
        Err(e) => {
            let p = paths.clone();
            ctx.pool
                .run(move || super::retiring::put_back(&p, &id))
                .await;
            return Err(e);
        }
    };
    fault_point!("tombstone.intent");
    // Unsettled: the append would be refused without writing, so nothing has changed yet.
    let p = paths.clone();
    let cut = if ctx.realms.instance_unsettled() {
        Err(NbmError::internal(
            "The instance journal could not sync its last line, so no realm is tombstoned until a start syncs it.",
            "Check the journal volume, then restart admin.",
        ))
    } else if off {
        Ok(())
    } else {
        ctx.pool.run(move || write(&p, "cut_off")).await
    };
    if let Err(e) = cut {
        if off {
            return Err(park_offline(ctx, id, e));
        }
        let p = paths.clone();
        ctx.pool
            .run(move || {
                if let Err(re) = remove_intent(&p.witness_dir(), &id) {
                    eprintln!(
                        "admin: the intent of the refused tombstone of {id} was not removed: {re}"
                    );
                    return;
                }
                super::retiring::put_back(&p, &id);
            })
            .await;
        return Err(e);
    }
    let mut realms = held.realms.clone();
    realms.remove(&id);
    let (p, r, a) = (paths.clone(), realms.clone(), ctx.starting.aside());
    ctx.pool.run(move || cut_off(&p, &id, &r, &a, now)).await;
    fault_point!("tombstone.cut_off");
    let settled = !ctx.realms.instance_unsettled();
    let appended = ctx
        .realms
        .append_tombstoned(now, &Actor::Socket(&who.actor), &id);
    let instance_head = match appended {
        Ok(h) => h,
        Err(e) if settled && ctx.realms.instance_unsettled() => {
            // The line may be in the file although its sync failed: whether the realm is
            // tombstoned is decided by the next start, which reads the file again and finishes
            // or undoes the tombstone from its intent. The intent (and any record set aside)
            // stays for that.
            eprintln!(
                "admin: the tombstone line of {id} was written but not synced ({}); restart admin to settle it",
                e.message
            );
            return Err(NbmError::internal(format!(
                    "The tombstone of the realm was written to the instance journal, but the write could not be synced: {}",
                    e.message
                ),
                "Check the journal volume, then restart admin: start-up finishes the tombstone if its line is on disk; if not, the realm stays offline until realm.tombstone runs again.",
            ));
        }
        Err(e) => return Err(park_offline(ctx, id, e)),
    };
    fault_point!("tombstone.commit");
    ctx.parked.unpark(&id);
    // The keys go next: nothing in the shared data directory can hold them back.
    ctx.signer
        .call(SignerRequest::RealmDrop { realm_id: id })
        .await
        .map_err(|e| {
            NbmError::internal(format!(
                    "The realm was tombstoned and is no longer served, but the signer could not drop its keys: {}",
                    e.message
                ),
                "Admin retries the clean-up on its next tick, and on start-up.",
            )
        })?;
    fault_point!("tombstone.signer");
    let p = paths.clone();
    ctx.pool.run(move || clean_up(&p, &id, now)).await?;
    // The intent goes last: while it exists, recovery knows the clean-up (the drop
    // included) isn't finished.
    let p = paths.clone();
    ctx.pool
        .run(move || remove_intent(&p.witness_dir(), &id))
        .await
        .map_err(|e| {
            NbmError::internal(
                format!(
                    "The realm was tombstoned, but its intent record could not be removed: {e}"
                ),
                "Restart admin: start-up recovery repeats the clean-up.",
            )
        })?;
    crate::registry::rebuild_logged(&paths, &realms, &ctx.starting.aside());
    Ok(json!({"realm_id": id, "tombstoned_at": rfc3339(now)?,
        "instance_journal_head": head_to_value(instance_head)}))
}

/// Parks the realm's tombstone, cut off but not recorded, and says so in `e`.
fn park_offline(ctx: &Ctx, id: RealmId, e: NbmError) -> NbmError {
    ctx.parked.park(id, offline());
    NbmError {
        message: format!("{} {}", e.message, offline().message),
        fix: offline().fix,
        ..e
    }
}

/// Why a realm whose tombstone was cut short between [`cut_off`] and its commit point waits:
/// it is offline, not tombstoned, and its intent is parked until `realm.tombstone` runs again.
pub(crate) fn offline() -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        Some("/args/realm".into()),
        "Its realm.tombstone stopped after the realm stopped being served and before the tombstone was recorded: the realm is offline and not tombstoned.",
        "Run realm.tombstone again to finish it.",
    )
}

/// Stops front serving a realm being tombstoned, just before its commit point and before any
/// step that can fail on something
/// outside admin (the signer): the registry is rebuilt from the live realms `others`, the
/// configuration file goes (front answers `503` for a realm it still lists without one) and
/// every session ends. Each step is tried and a failure logged; the clean-up after the
/// signer step repeats them.
pub(crate) fn cut_off(
    paths: &Paths,
    id: &RealmId,
    others: &BTreeMap<RealmId, RealmEntry>,
    aside: &crate::set_aside::Aside,
    now: i64,
) {
    crate::registry::rebuild_logged(paths, others, aside);
    match std::fs::remove_file(paths.config(id)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("admin: {}: {e}", paths.config(id).display());
        }
        _ => {}
    }
    end_sessions(paths, id, now);
}

/// Ends every session, family and gate session, then deletes the store, configuration,
/// witness files and images. Every deletion is tried; the first failure is returned.
pub(crate) fn clean_up(paths: &Paths, id: &RealmId, now: i64) -> Result<(), NbmError> {
    // The store is about to go, so a failure to end its sessions first changes nothing
    // anyone can observe: it is logged, and the deletion proceeds.
    // Recovery repeats this after the store may already be gone.
    end_sessions(paths, id, now);
    let witness = paths.witness_dir();
    let files = [
        paths.config(id),
        witness_head_path(&witness, id),
        witness_gen_path(&witness, id),
        nbm_store::witness::witness_journal_full_path(&witness, id),
        crate::unflushed::record(paths, id),
        super::retiring::path(paths, id),
        super::finalise::members_path(paths, id),
    ];
    let mut first_error: Option<NbmError> = None;
    let mut note = |e: NbmError| {
        eprintln!("admin: clean-up of the tombstoned realm {id}: {e}");
        first_error.get_or_insert(e);
    };
    if let Err((f, e)) = crate::shared_dir::remove_store_files(paths, id) {
        note(failed(&f, &e));
    }
    for f in files {
        match std::fs::remove_file(&f) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => note(failed(&f, &e)),
        }
    }
    fault_point!("tombstone.config");
    if let Err(e) = assets::remove_all(&paths.config_dir(), id) {
        note(e);
    }
    first_error.map_or(Ok(()), |e| {
        Err(NbmError::internal(
            format!(
                "The realm was tombstoned, but its clean-up was incomplete: {}",
                e.message
            ),
            "Restart admin: start-up recovery repeats the clean-up.",
        ))
    })
}

fn failed(path: &std::path::Path, e: &std::io::Error) -> NbmError {
    NbmError::internal(
        format!("{}: {e}", path.display()),
        "Check the directory permissions.",
    )
}

/// Ends every session, family and gate session of a store still there; a failure is logged.
fn end_sessions(paths: &Paths, id: &RealmId, now: i64) {
    if paths.store(id).exists() {
        if let Err(e) = end_everything(paths, id, now) {
            eprintln!("admin: ending the sessions of the tombstoned realm {id}: {e}");
        }
    }
}

fn end_everything(paths: &Paths, id: &RealmId, now: i64) -> Result<(), NbmError> {
    let mut store = crate::wal_verdict::open_checked(paths, id)?;
    store.write_tx(|tx| {
        let sq = |e| nbm_store::StoreError::sqlite(tx, e);
        tx.execute(
            "UPDATE sessions SET ended_at = ?1, end_reason = 'realm_tombstoned' WHERE ended_at IS NULL",
            [now],
        )
        .map_err(sq)?;
        tx.execute(
            "UPDATE families SET revoked_at = ?1, revoke_reason = 'realm_tombstoned' WHERE revoked_at IS NULL",
            [now],
        )
        .map_err(sq)?;
        tx.execute("DELETE FROM gate_sessions", []).map_err(sq)?;
        Ok(())
    })?;
    Ok(())
}

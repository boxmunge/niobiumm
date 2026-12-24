//! `realm.tombstone` (contract §6.9, spec §10 "Tombstoning"). The tombstone in
//! `instance.jsonl` is the commit point; everything after it is clean-up that start-up
//! recovery repeats if admin stops part-way. The realm journal is kept.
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
    let (id, paths) = (held.id, ctx.paths.clone());
    let who = Requester {
        actor: req.actor.clone(),
        request_id: req.id.clone(),
        system: false,
    };
    let now = ctx.clock.now();
    let (p, args) = (paths.clone(), req.args.clone());
    let intent = ctx
        .pool
        .run(move || -> Result<(), NbmError> {
            no_open_intent(&p, &id, &id.to_string())?;
            // Placeholder: a tombstone commits no realm journal lines, so there is no
            // real `head_before`; recovery must not read this seq-0 head as one.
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
                step: "intent",
            };
            write_open_intent(&p, &id, intent)
        })
        .await;
    if let Err(e) = intent {
        let p = paths.clone();
        ctx.pool
            .run(move || super::retiring::put_back(&p, &id))
            .await;
        return Err(e);
    }
    fault_point!("tombstone.intent");
    // Unsettled before the append: it is refused without writing, so the line is not there.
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
            return Err(NbmError::new(
                ErrorCode::Internal,
                None,
                format!(
                    "The tombstone of the realm was written to the instance journal, but the write could not be synced: {}",
                    e.message
                ),
                "Check the journal volume, then restart admin: start-up finishes the tombstone if its line is on disk and undoes it if not.",
            ));
        }
        Err(e) => {
            let p = paths.clone();
            let removed = ctx
                .pool
                .run(move || {
                    let removed = remove_intent(&p.witness_dir(), &id);
                    if removed.is_ok() {
                        super::retiring::put_back(&p, &id);
                    }
                    removed
                })
                .await;
            if let Err(re) = removed {
                eprintln!(
                    "admin: the intent of the refused tombstone of {id} was not removed: {re}"
                );
            }
            return Err(e);
        }
    };
    fault_point!("tombstone.commit");
    ctx.parked.unpark(&id);
    let mut realms = held.realms.clone();
    realms.remove(&id);
    let (p, r, a) = (paths.clone(), realms.clone(), ctx.starting.aside());
    ctx.pool.run(move || cut_off(&p, &id, &r, &a, now)).await;
    // The keys go next: nothing in the shared data directory can hold them back.
    ctx.signer
        .call(SignerRequest::RealmDrop { realm_id: id })
        .await
        .map_err(|e| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!(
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
            NbmError::new(
                ErrorCode::Internal,
                None,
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

/// Stops front serving a tombstoned realm before any step that can fail on something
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
    if paths.store(id).exists() {
        if let Err(e) = end_everything(paths, id, now) {
            eprintln!("admin: ending the sessions of the tombstoned realm {id}: {e}");
        }
    }
}

/// Ends every session, family and gate session, then deletes the store, configuration,
/// witness files and images. Every deletion is tried; the first failure is returned.
pub(crate) fn clean_up(paths: &Paths, id: &RealmId, now: i64) -> Result<(), NbmError> {
    // The store is about to go, so a failure to end its sessions first changes nothing
    // anyone can observe: it is logged, and the deletion proceeds.
    // Recovery repeats this after the store may already be gone.
    if paths.store(id).exists() {
        if let Err(e) = end_everything(paths, id, now) {
            eprintln!("admin: ending the sessions of the tombstoned realm {id}: {e}");
        }
    }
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
        Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!(
                "The realm was tombstoned, but its clean-up was incomplete: {}",
                e.message
            ),
            "Restart admin: start-up recovery repeats the clean-up.",
        ))
    })
}

fn failed(path: &std::path::Path, e: &std::io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{}: {e}", path.display()),
        "Check the directory permissions.",
    )
}

fn end_everything(paths: &Paths, id: &RealmId, now: i64) -> Result<(), NbmError> {
    let mut store = crate::wal_verdict::open_checked(paths, id)?;
    store.write_tx(|tx| {
        let sq = |e| nbm_store::StoreError::Sqlite {
            path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
            source: e,
        };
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

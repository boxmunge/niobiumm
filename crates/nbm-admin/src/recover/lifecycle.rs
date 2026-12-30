//! Intents decided by the instance journal (creation, tombstoning) and intents discarded
//! before their first visible effect.
use super::forward::{redo_keys, target_config, write_config_if_differs};
use super::{internal, Fail, Outcome};
use crate::ctx::Ctx;
use crate::ops::commit_op::{entry, write_config_copy, Requester};
use crate::paths::Paths;
use nbm_journal::{
    commit, remove_intent, Actor, CommitCtx, Event, IntentExtra, IntentRecord, JournalFile,
    OpCommit,
};
use nbm_proto::SignerRequest;
use nbm_store::audit::append;
use nbm_store::{RealmConfig, StoreError};
use nbm_types::{Clock, NbmError, RealmId};
use rusqlite::Transaction;
use serde_json::{json, Value};
use std::sync::Arc;

fn intent_gone(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    remove_intent(&paths.witness_dir(), id).map_err(|e| {
        internal(
            format!("the intent record of {id} could not be removed: {e}"),
            "Check the witness directory permissions, then restart admin.",
        )
    })
}

/// `realm.tombstone`: the tombstone in the instance journal is the commit point. Without it,
/// an intent at step `intent` is undone; one at `cut_off` may have stopped front serving the
/// realm, so the realm is cut off again and the intent parked until `realm.tombstone` runs
/// again (the realm is offline, not tombstoned).
pub(super) async fn tombstone(
    ctx: &Ctx,
    id: RealmId,
    tombstoned: bool,
    step: &str,
) -> Result<Outcome, Fail> {
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    if ctx.realms.instance_unsettled() {
        // The tombstone's line may be in the file although this process never applied it, or
        // read from it although it is not yet on disk (the file could not be synced at open).
        return Err(Fail::Retry(internal(
            format!("the instance journal could not sync its last line, which may tombstone {id}"),
            "Check the journal volume, then restart admin: start-up reads the instance journal again and finishes or undoes the tombstone.",
        )));
    }
    if !tombstoned && step == "cut_off" {
        let (p, mut others, aside) = (paths.clone(), ctx.realms.all().0, ctx.starting.aside());
        others.remove(&id);
        ctx.pool
            .run(move || crate::ops::tombstone::cut_off(&p, &id, &others, &aside, now))
            .await;
        return Err(Fail::Parked(crate::ops::tombstone::offline()));
    }
    if !tombstoned {
        // An operation's record a refused tombstone set aside comes back with the realm.
        ctx.pool
            .run(move || {
                intent_gone(&paths, &id)?;
                crate::ops::retiring::put_back(&paths, &id);
                Ok::<(), NbmError>(())
            })
            .await?;
        return Ok(Outcome::Discarded);
    }
    // As in the op: front stops serving the realm first, then the keys go; the intent
    // stays until the clean-up is done too, so a failure of either is retried.
    let (p, others, aside) = (paths.clone(), ctx.realms.all().0, ctx.starting.aside());
    ctx.pool
        .run(move || crate::ops::tombstone::cut_off(&p, &id, &others, &aside, now))
        .await;
    ctx.signer
        .call(SignerRequest::RealmDrop { realm_id: id })
        .await?;
    let p = paths.clone();
    ctx.pool
        .run(move || crate::ops::tombstone::clean_up(&p, &id, now))
        .await?;
    ctx.pool.run(move || intent_gone(&paths, &id)).await?;
    Ok(Outcome::RolledForward)
}

/// `realm.create` before its first journal commit: `realm.created` in the instance journal
/// is the commit point.
pub(super) async fn create(
    ctx: &Ctx,
    id: RealmId,
    rec: IntentRecord,
    live: bool,
) -> Result<Outcome, Fail> {
    if ctx.realms.instance_unsettled() {
        // The creation's line may be in the file although this process never applied it, or
        // read from it although it is not yet on disk (the file could not be synced at open).
        return Err(Fail::Retry(internal(
            format!("the instance journal could not sync its last line, which may create {id}"),
            "Check the journal volume, then restart admin: start-up reads the instance journal again and finishes or undoes the creation.",
        )));
    }
    if !live {
        // The intent goes last (with the files): a failed drop is retried next start.
        ctx.signer
            .call(SignerRequest::RealmDrop { realm_id: id })
            .await?;
        // An incomplete clean-up keeps the intent, so it is repeated.
        let paths = ctx.paths.clone();
        ctx.pool
            .run(move || crate::ops::apply::create::clean_up(&paths, &id))
            .await?;
        return Ok(Outcome::Discarded);
    }
    let target = target_config(&id, &rec)?.ok_or_else(|| {
        internal(
            format!("the creation intent of {id} has no target configuration"),
            "Report this: admin passed the commit point without recording the realm's configuration.",
        )
    })?;
    redo_keys(ctx, &target).await?;
    let (paths, clock) = (ctx.paths.clone(), Arc::clone(&ctx.clock));
    ctx.pool
        .run(move || first_commit(&paths, &*clock, &rec, &target))
        .await?;
    Ok(Outcome::RolledForward)
}

/// The lines of creation's first journal commit, built as the op builds them:
/// `realm.created`, `realm.applied`, and `client.secret_rotated` for the client named by the
/// recorded `mint_for`, if any.
fn creation_lines(
    rec: &IntentRecord,
    cfg: &RealmConfig,
) -> Result<Vec<(Event, Value, Value)>, NbmError> {
    let minted = match rec.args_redacted.get("mint_for") {
        None | Some(Value::Null) => None,
        Some(label) => {
            let found = cfg
                .clients
                .iter()
                .find(|c| c.label.as_ref().map(|l| l.as_str()) == label.as_str());
            let client = found.ok_or_else(|| {
                internal(
                    format!(
                        "the creation intent of {} mints for {label}, which its configuration doesn't hold",
                        cfg.realm.realm_id
                    ),
                    "Report this: admin recorded an inconsistent creation.",
                )
            })?;
            Some(client.client_id)
        }
    };
    let mut lines = vec![crate::ops::apply::create::created_line(cfg)];
    lines.extend(crate::ops::apply::applied_lines(
        cfg,
        true,
        minted.as_ref(),
    )?);
    Ok(lines)
}

/// Runs the realm journal's first commit from the recorded target, as `system`.
fn first_commit(
    paths: &Paths,
    clock: &dyn Clock,
    rec: &IntentRecord,
    cfg: &RealmConfig,
) -> Result<(), NbmError> {
    let id = cfg.realm.realm_id;
    let path = paths.realm_journal(&id);
    // A crash between creating the journal and the commit leaves it empty.
    let mut journal = if path.exists() {
        JournalFile::open(&path)?
    } else {
        JournalFile::create(&path)?
    };
    let mut store = crate::wal_verdict::open_checked(paths, &id)?;
    let now = clock.now();
    let effects = |tx: &Transaction| -> Result<(), StoreError> {
        write_config_copy(tx, cfg, now)?;
        let details = json!({"recovered": rec.op, "step": rec.step});
        let entry = entry(&Requester::system(), &id, now, "realm.applied", details);
        append(tx, &entry).map(drop)
    };
    let write_file = || write_config_if_differs(paths, cfg);
    let op = OpCommit {
        name: "realm.create",
        store_effects: &effects,
        admin_lines: creation_lines(rec, cfg)?,
        intent_extra: IntentExtra {
            args_redacted: rec.args_redacted.clone(),
            target_config: rec.target_config.clone(),
            kids: rec.kids.clone(),
            rows: rec.rows.clone(),
        },
        after_intent: Some(&write_file),
        finalise: false,
        lines_from_effects: None,
    };
    let mut cctx = CommitCtx {
        journal: &mut journal,
        realm_id: &id,
        witness_dir: &paths.witness_dir(),
        clock,
        actor: Actor::System,
    };
    commit(&mut cctx, &mut store, Some(op)).map(drop)
}

/// An intent without lines, before its first visible effect: the signer keeps only the keys
/// of the configuration in force, and the intent goes.
pub(super) async fn discard(ctx: &Ctx, id: RealmId) -> Result<Outcome, Fail> {
    let paths = ctx.paths.clone();
    let cfg = ctx
        .pool
        .run(move || nbm_store::read_config(&paths.config(&id), &id))
        .await?;
    let kids = super::forward::unretired(&cfg);
    ctx.signer
        .call(SignerRequest::KeyKeepOnly { realm_id: id, kids })
        .await?;
    let paths = ctx.paths.clone();
    ctx.pool.run(move || intent_gone(&paths, &id)).await?;
    Ok(Outcome::Discarded)
}

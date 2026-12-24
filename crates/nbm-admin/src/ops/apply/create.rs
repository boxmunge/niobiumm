//! Creating a realm (spec §10 "Creating a realm", steps 1-8). The instance journal's
//! `realm.created` is the commit point: a failure before it is cleaned up completely and
//! the error names the step; after it, the realm exists and start-up recovery rolls the
//! intent forward.
use super::args::ApplyArgs;
use super::effects::{self, Commit, Requester};
use super::plan::{plan_apply, skeleton, ApplyPlan};
use super::validate::validate_apply;
use crate::ctx::Ctx;
use crate::fault_point;
use crate::ops::commit_op::{write_open_intent, OpenIntent};
use crate::ops::signer_ops::generate_key;
use crate::paths::Paths;
use crate::secret::{new_realm_id, random_bytes};
use nbm_journal::{witness_gen_path, write_gen, Actor, Event, JournalFile, RealmEntry, ZERO_HASH};
use nbm_jws::PublicJwk;
use nbm_proto::SignerRequest;
use nbm_store::{write_config, Head, KeyEntry, KeyState, RealmConfig};
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

fn at_step(step: &str, e: NbmError) -> NbmError {
    let message = format!(
        "Creating the realm failed at step {step}: {}",
        e.message.trim_end_matches('.')
    );
    NbmError {
        message: format!("{message}."),
        ..e
    }
}

fn io(path: &std::path::Path, e: &std::io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{}: {e}", path.display()),
        "Check the directory permissions and disk space, then retry.",
    )
}

/// Writes the creation's intent record (spec §10 "Creating a realm" steps 2-3).
fn save_intent(
    paths: &Paths,
    id: &RealmId,
    args: &Value,
    target: &RealmConfig,
    kids: Vec<String>,
    step: &str,
) -> Result<(), NbmError> {
    let genesis = Head {
        seq: 0,
        hash: ZERO_HASH,
    };
    let intent = OpenIntent {
        op: "realm.create",
        args,
        target: Some(target),
        head_before: genesis,
        kids,
        step,
    };
    write_open_intent(paths, id, intent)
}

/// Removes everything a creation wrote before its commit point, the intent record last and
/// only once everything else is gone, so an incomplete clean-up is repeated at start-up.
///
/// # Errors
/// `internal` naming the first file that could not be removed.
pub(crate) fn clean_up(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let mut first = remove_if_present(&paths.config(id)).err();
    if let Err((f, e)) = crate::shared_dir::remove_store_files(paths, id) {
        first.get_or_insert(io(&f, &e));
    }
    if let Err(e) = remove_if_present(&witness_gen_path(&paths.witness_dir(), id)) {
        first.get_or_insert(e);
    }
    if let Some(e) = first {
        return Err(e);
    }
    remove_if_present(&nbm_journal::witness_intent_path(&paths.witness_dir(), id))
}

fn remove_if_present(f: &std::path::Path) -> Result<(), NbmError> {
    match std::fs::remove_file(f) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(f, &e)),
    }
}

/// Step 3: registers the realm with the signer and makes an active and a next key.
async fn make_keys(
    ctx: &Ctx,
    id: RealmId,
    issuer: String,
    now: u64,
) -> Result<Vec<KeyEntry>, NbmError> {
    ctx.signer
        .call(SignerRequest::RealmRegister {
            realm_id: id,
            issuer,
        })
        .await?;
    let mut jwks = Vec::new();
    for _ in 0..2 {
        let jwk = generate_key(ctx, id).await?;
        jwks.push(jwk);
    }
    let [active, next] = <[PublicJwk; 2]>::try_from(jwks).map_err(|_| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            "The signer made the wrong number of keys.",
            "Report this as a bug.",
        )
    })?;
    ctx.signer
        .call(SignerRequest::KeyActivate {
            realm_id: id,
            kid: active.kid.clone(),
        })
        .await?;
    let key = |jwk: PublicJwk, state, activated_at| KeyEntry {
        kid: jwk.kid.clone(),
        public_jwk: jwk,
        state,
        created_at: now,
        activated_at,
        retiring_at: None,
        retired_at: None,
    };
    Ok(vec![
        key(active, KeyState::Active, Some(now)),
        key(next, KeyState::Next, None),
    ])
}

/// Steps 4 and 5: the configuration file, then the store and its generation witness.
fn write_files(
    paths: &Paths,
    id: &RealmId,
    target: &RealmConfig,
) -> Result<(), (&'static str, NbmError)> {
    write_config(&paths.config_dir(), target)
        .map_err(|e| ("create.config", io(&paths.config(id), &e)))?;
    fault_point!("create.config");
    let gen: [u8; 32] = random_bytes().map_err(|e| ("create.store", e))?;
    crate::new_store::create(paths, id, gen).map_err(|e| ("create.store", e))?;
    write_gen(&paths.witness_dir(), id, gen).map_err(|e| {
        (
            "create.store",
            io(&witness_gen_path(&paths.witness_dir(), id), &e),
        )
    })?;
    fault_point!("create.store");
    Ok(())
}

/// The `realm.created` line that leads the realm journal's first commit.
pub(crate) fn created_line(cfg: &RealmConfig) -> (Event, Value, Value) {
    (
        Event::RealmCreated,
        json!({"slug": cfg.realm.slug, "auth_host": cfg.realm.auth_host}),
        json!({}),
    )
}

/// Step 7: the realm journal's first commit.
fn first_commit(
    paths: &Paths,
    ctx_clock: &dyn nbm_types::Clock,
    who: &Requester,
    args: &Value,
    plan: &ApplyPlan,
    kids: Vec<String>,
) -> Result<(), NbmError> {
    let id = plan.target.realm.realm_id;
    let mut journal = JournalFile::create(&paths.realm_journal(&id))?;
    let lead = vec![created_line(&plan.target)];
    effects::run_commit(
        Commit {
            paths,
            realm_id: id,
            clock: ctx_clock,
            who,
            op: "realm.create",
            args,
            plan,
            lead,
            write_file: false,
            kids,
            to_remove: &BTreeSet::new(),
        },
        &mut journal,
    )
}

pub async fn create(
    ctx: &Ctx,
    who: &Requester,
    args: &Value,
    a: ApplyArgs,
    mut realms: BTreeMap<RealmId, RealmEntry>,
) -> Result<Value, NbmError> {
    let paths = ctx.paths.clone();
    let others = super::others_for(&paths, &realms, None, &a)?;
    let v = validate_apply(&a, None, &others, &BTreeSet::new())?;
    let now_i = ctx.clock.now();
    let now = super::unsigned_now(now_i)?;
    let id = new_realm_id()?;
    // Held from before the commit point through the first journal commit.
    let _realm = ctx.locks.lock(&id).await;
    let mut plan = plan_apply(&v, &skeleton(&v, id, now)?, true, now, &BTreeMap::new())?;
    save_intent(&paths, &id, args, &plan.target, Vec::new(), "intent")
        .map_err(|e| at_step("create.intent", e))?;
    fault_point!("create.intent");
    // Unsettled before the append: it is refused without writing, so the line is not there.
    let settled = !ctx.realms.instance_unsettled();
    let pre_commit = async {
        let keys = make_keys(ctx, id, plan.target.realm.issuer.clone(), now)
            .await
            .map_err(|e| ("create.keys", e))?;
        plan.target.keys = keys;
        let kids: Vec<String> = plan.target.keys.iter().map(|k| k.kid.clone()).collect();
        save_intent(&paths, &id, args, &plan.target, kids, "keys")
            .map_err(|e| ("create.keys", e))?;
        fault_point!("create.keys");
        let (p, target) = (paths.clone(), plan.target.clone());
        ctx.pool.run(move || write_files(&p, &id, &target)).await?;
        ctx.realms
            .append_created(
                now_i,
                &Actor::Socket(&who.actor),
                &id,
                &v.slug,
                &v.auth_host,
            )
            .map_err(|e| ("create.instance_journal", e))
    };
    if let Err((step, e)) = pre_commit.await {
        if step == "create.instance_journal" && settled && ctx.realms.instance_unsettled() {
            return Err(unsynced(&id, &e));
        }
        if let Err(drop_err) = ctx
            .signer
            .call(SignerRequest::RealmDrop { realm_id: id })
            .await
        {
            eprintln!("admin: realm.drop for the failed creation of {id}: {drop_err}");
        }
        let p = paths.clone();
        if let Err(ce) = ctx.pool.run(move || clean_up(&p, &id)).await {
            eprintln!("admin: clean-up of the failed creation of {id} is incomplete; start-up recovery repeats it: {ce}");
        }
        return Err(at_step(step, e));
    }
    fault_point!("create.instance_journal");
    realms.insert(
        id,
        RealmEntry {
            slug: v.slug.clone(),
            auth_host: v.auth_host.clone(),
            created_at: now_i,
        },
    );
    let job = (
        paths.clone(),
        Arc::clone(&ctx.clock),
        who.clone(),
        args.clone(),
    );
    let aside = ctx.starting.aside();
    let kids: Vec<String> = plan.target.keys.iter().map(|k| k.kid.clone()).collect();
    let plan = ctx
        .pool
        .run(move || {
            let (paths, clock, who, args) = job;
            first_commit(&paths, &*clock, &who, &args, &plan, kids)
                .map_err(|e| at_step("create.realm_journal", e))?;
            fault_point!("create.realm_journal");
            let gc = effects::collect_assets(&paths, &id, &plan.target);
            effects::audit_cleanup_failure(&paths, &id, &who, now_i, &gc);
            crate::registry::rebuild_logged(&paths, &realms, &aside);
            Ok::<_, NbmError>(plan)
        })
        .await?;
    Ok(super::result(&id, true, &plan, 0))
}

/// `realm.created` may be in the instance journal although its sync failed: nothing is
/// undone (keys, files and intent stay), and the next start, which reads the file again,
/// finishes the creation if the line is there and undoes it if not.
fn unsynced(id: &RealmId, e: &NbmError) -> NbmError {
    eprintln!(
        "admin: the creation line of {id} was written but not synced ({}); restart admin to settle it",
        e.message
    );
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!(
            "The creation of the realm was written to the instance journal, but the write could not be synced: {}",
            e.message
        ),
        "Check the journal volume, then restart admin: start-up finishes the creation if its line is on disk and undoes it if not.",
    )
}

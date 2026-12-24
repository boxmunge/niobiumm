//! What the configuration ops after `realm.apply` share: resolving and locking the realm,
//! reading its ready configuration, and the open-intent guard.
use super::apply::{not_ready, refuse_state};
use super::read::resolve;
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::state::{inspect, Inspection, RealmState};
use nbm_journal::{witness_intent_path, RealmEntry};
use nbm_store::RealmConfig;
use nbm_types::{ErrorCode, NbmError, RealmId, RealmSlug};
use std::collections::BTreeMap;
use tokio::sync::{MutexGuard, OwnedMutexGuard};

/// The realm's op lock (and, for an op that changes the realm set, the configuration lock),
/// held until dropped, with the realm set as it was when they were taken.
pub(crate) struct Held<'a> {
    _config: Option<MutexGuard<'a, ()>>,
    _realm: OwnedMutexGuard<()>,
    pub id: RealmId,
    pub realms: BTreeMap<RealmId, RealmEntry>,
}

/// Takes the realm's lock only. An op that changes nothing shared between realms (no slug,
/// gate host or registry entry) never waits for another realm's work.
///
/// # Errors
/// `realm_not_found`, `realm_tombstoned`, or `realm_not_ready` when the instance journal
/// is too new to change anything.
pub(crate) async fn hold<'a>(ctx: &'a Ctx, slug: &RealmSlug) -> Result<Held<'a>, NbmError> {
    let (id, _, too_new) = resolve(ctx, slug)?;
    held(ctx, None, id, too_new, slug.as_str(), false).await
}

/// [`hold`] for `realm.tombstone`, which changes the realm set: the configuration lock first,
/// then the realm's lock (the order every such op uses). On a realm set aside at start-up,
/// whose unfinished operation nothing retries, that operation's record is dropped (logged)
/// under the locks, since the realm is being retired.
///
/// # Errors
/// As [`hold`]; `internal` when the record can't be removed.
pub(crate) async fn hold_config_retiring<'a>(
    ctx: &'a Ctx,
    slug: &RealmSlug,
) -> Result<Held<'a>, NbmError> {
    let config = ctx.config_lock.lock().await;
    let (id, _, too_new) = resolve(ctx, slug)?;
    held(ctx, Some(config), id, too_new, slug.as_str(), true).await
}

/// [`hold`] for a caller that already knows the realm id (the maintenance tick).
///
/// # Errors
/// `realm_not_ready` when the instance journal is too new; `conflict` while an intent is open.
pub(crate) async fn hold_id(ctx: &Ctx, id: RealmId) -> Result<Held<'_>, NbmError> {
    let too_new = ctx.realms.all().1;
    held(ctx, None, id, too_new, &id.to_string(), false).await
}

async fn held<'a>(
    ctx: &'a Ctx,
    config: Option<MutexGuard<'a, ()>>,
    id: RealmId,
    too_new: bool,
    name: &str,
    retiring: bool,
) -> Result<Held<'a>, NbmError> {
    if too_new {
        return Err(not_ready("journal_too_new"));
    }
    let realm = ctx.locks.lock(&id).await;
    let realms = ctx.realms.all().0;
    // The realm may have been tombstoned while this op waited for its lock.
    if !realms.contains_key(&id) {
        return Err(NbmError::new(
            ErrorCode::RealmTombstoned,
            Some("/args/realm".into()),
            format!("The realm `{name}` was retired while this operation waited."),
            "Nothing was changed; the realm no longer exists.",
        ));
    }
    if retiring && ctx.starting.set_aside(&id).is_some() {
        drop_intent(&ctx.paths, &id)?;
    }
    no_open_intent(&ctx.paths, &id, name)?;
    Ok(Held {
        _config: config,
        _realm: realm,
        id,
        realms,
    })
}

/// The realm's configuration and what else one read found, for a realm that is `ready`.
///
/// # Errors
/// `realm_not_ready` for any other state.
pub(crate) fn ready(
    paths: &Paths,
    id: &RealmId,
    now: i64,
) -> Result<(RealmConfig, Inspection), NbmError> {
    let found = inspect(paths, id, false, now);
    match (found.state, found.config.clone()) {
        (RealmState::Ready, Some(cfg)) => Ok((cfg, found)),
        (state, _) => Err(refuse_state(state)),
    }
}

/// Refuses a mutating op while an interrupted operation on the realm is unfinished: start-up
/// recovery (or a later retry) still has to finish it from its intent record.
///
/// # Errors
/// `conflict` when `witness/<realm_id>.intent` exists.
pub(crate) fn no_open_intent(paths: &Paths, id: &RealmId, realm: &str) -> Result<(), NbmError> {
    if witness_intent_path(&paths.witness_dir(), id).exists() {
        return Err(intent_conflict(realm));
    }
    Ok(())
}

/// Removes the realm's open intent record, if it has one, naming its op in the log.
fn drop_intent(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let witness = paths.witness_dir();
    let op = match nbm_journal::read_intent(&witness, id) {
        Ok(None) => return Ok(()),
        Ok(Some(rec)) => rec.op,
        Err(e) => format!("operation whose record can't be read ({e})"),
    };
    eprintln!(
        "admin: realm.tombstone of {id}, set aside at start-up: its unfinished {op} is dropped"
    );
    nbm_journal::remove_intent(&witness, id).map_err(|e| {
        crate::server::io_fail("cannot remove", &witness_intent_path(&witness, id), &e)
    })
}

/// The `conflict` [`no_open_intent`] refuses with.
pub(crate) fn intent_conflict(realm: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        Some("/args/realm".into()),
        format!(
            "An interrupted operation on realm {realm} is still being finished; it is retried automatically."
        ),
        "Retry shortly; health shows the realm's intent_open warning until it is finished. On a realm awaiting finalise, restore.finalise finishes it.",
    )
}

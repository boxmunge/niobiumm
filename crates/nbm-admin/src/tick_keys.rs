//! The tick's key work (spec §2.6): retire keys that have been retiring for a day, drop
//! retired keys from the configuration once the signer no longer holds them, and rotate
//! when the active key is 90 days old. Each is a configuration op with an intent, run by
//! `key_change`; each re-checks that it is due under the realm's locks.
use crate::ctx::Ctx;
use crate::keys::{key_info, rotation_due, PUBLISHED_SECS};
use crate::ops::commit_op::Requester;
use crate::ops::key_change::{self, Change, Plan};
use crate::ops::keys_rotate::scheduled;
use crate::ops::realm_op::hold_id;
use crate::ops::signer_ops::key_list;
use nbm_proto::SignerRequest;
use nbm_store::{read_config, KeyState, RealmConfig};
use nbm_types::{NbmError, RealmId};
use serde_json::json;

/// Kids of keys that have been retiring for more than 24 hours.
fn retirable(cfg: &RealmConfig, now: u64) -> Vec<String> {
    cfg.keys
        .iter()
        .filter(|k| k.state == KeyState::Retiring)
        .filter(|k| {
            k.retiring_at
                .is_some_and(|t| now > t.saturating_add(PUBLISHED_SECS))
        })
        .map(|k| k.kid.clone())
        .collect()
}

/// A plan that changes key states only: nothing is activated or journaled.
fn plan(target: RealmConfig, delete: Vec<String>) -> Plan {
    Plan {
        target,
        new_active: None,
        retiring_kid: None,
        next_kid: None,
        delete,
    }
}

/// Marks keys retired after their grace period and deletes their private keys. Returns the
/// kids retired.
///
/// # Errors
/// As [`key_change::run`].
pub(crate) async fn retire(ctx: &Ctx, id: RealmId) -> Result<Vec<String>, NbmError> {
    let held = hold_id(ctx, id).await?;
    let change = Change {
        op: "keys.retire",
        audit_event: "keys.retired",
        fresh: 0,
        due: &|cfg, now| !retirable(cfg, now).is_empty(),
        plan: &|cfg, _, now| {
            let doomed = retirable(cfg, now);
            let mut target = cfg.clone();
            for k in target.keys.iter_mut().filter(|k| doomed.contains(&k.kid)) {
                k.state = KeyState::Retired;
                k.retired_at = Some(now);
            }
            plan(target, doomed)
        },
    };
    let done = key_change::run(ctx, held.id, &Requester::system(), &json!({}), change).await?;
    Ok(done.map(|p| p.delete).unwrap_or_default())
}

/// Removes retired keys from the configuration once `key.list` shows their private keys are
/// gone; a private key still there is deleted first and the entry goes on a later tick.
/// Returns whether the configuration changed.
///
/// # Errors
/// As [`key_change::run`], or the signer's refusal.
pub(crate) async fn prune(ctx: &Ctx, id: RealmId) -> Result<bool, NbmError> {
    let paths = ctx.paths.clone();
    let cfg = ctx
        .pool
        .run(move || read_config(&paths.config(&id), &id))
        .await?;
    let retired: Vec<String> = cfg
        .keys
        .iter()
        .filter(|k| k.state == KeyState::Retired)
        .map(|k| k.kid.clone())
        .collect();
    if retired.is_empty() {
        return Ok(false);
    }
    let held = key_list(ctx, id).await?;
    let lingering: Vec<String> = retired
        .iter()
        .filter(|k| held.contains(*k))
        .cloned()
        .collect();
    if !lingering.is_empty() {
        eprintln!("admin: {id}: deleting the private keys of retired keys the signer still holds");
        let kids = lingering.clone();
        ctx.signer
            .call(SignerRequest::KeyDelete { realm_id: id, kids })
            .await?;
    }
    let held = key_list(ctx, id).await?;
    let gone: Vec<String> = retired.into_iter().filter(|k| !held.contains(k)).collect();
    if gone.is_empty() {
        return Ok(false);
    }
    let realm = hold_id(ctx, id).await?;
    let is_gone = |k: &nbm_store::KeyEntry| k.state == KeyState::Retired && gone.contains(&k.kid);
    let change = Change {
        op: "keys.retire",
        audit_event: "keys.pruned",
        fresh: 0,
        due: &|cfg, _| cfg.keys.iter().any(is_gone),
        plan: &|cfg, _, _| {
            let mut target = cfg.clone();
            target.keys.retain(|k| !is_gone(k));
            plan(target, Vec::new())
        },
    };
    let done = key_change::run(ctx, realm.id, &Requester::system(), &json!({}), change).await?;
    Ok(done.is_some())
}

/// Rotates the realm's keys when the active key is 90 days old and `next` has been
/// published for a day. Returns whether it did.
///
/// # Errors
/// As [`key_change::run`].
pub(crate) async fn rotate(ctx: &Ctx, id: RealmId) -> Result<bool, NbmError> {
    let held = hold_id(ctx, id).await?;
    let change = Change {
        op: "keys.rotate",
        audit_event: "keys.rotated",
        fresh: 1,
        due: &|cfg, now| key_info(cfg).is_ok_and(|k| rotation_due(&k, now)),
        plan: &scheduled,
    };
    let done = key_change::run(ctx, held.id, &Requester::system(), &json!({}), change).await?;
    Ok(done.is_some())
}

//! `keys.rotate` (contract §6.15, spec §10 "keys.rotate"): a new active and a new next key.
//! The shared change machinery, and the rule that every configuration written keeps one
//! active key (with `activated_at`) and one next key, live in `key_change`.
use super::commit_op::Requester;
use super::key_change::{self, Change, Plan};
use super::realm_op::hold;
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use nbm_jws::PublicJwk;
use nbm_store::{KeyEntry, KeyState, RealmConfig};
use nbm_types::{ErrorCode, NbmError};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: nbm_types::RealmSlug,
    #[serde(default)]
    retire_previous_now: bool,
}

pub(crate) fn key(jwk: PublicJwk, state: KeyState, now: u64) -> KeyEntry {
    KeyEntry {
        kid: jwk.kid.clone(),
        public_jwk: jwk,
        state,
        created_at: now,
        activated_at: (state == KeyState::Active).then_some(now),
        retiring_at: None,
        retired_at: None,
    }
}

/// The previous active key retires (now, or after the grace period), the previous next key
/// retires at once, and the two new keys take their places. Retiring at once also retires
/// any key still retiring from an earlier rotation, so only the two new keys stay verifiable.
fn emergency(current: &RealmConfig, fresh: Vec<PublicJwk>, retire_now: bool, now: u64) -> Plan {
    let mut target = current.clone();
    let (mut retiring_kid, mut delete) = (None, Vec::new());
    for k in &mut target.keys {
        let retire = match k.state {
            KeyState::Active if !retire_now => {
                k.state = KeyState::Retiring;
                k.retiring_at = Some(now);
                retiring_kid = Some(k.kid.clone());
                false
            }
            KeyState::Active | KeyState::Next => true,
            KeyState::Retiring => retire_now,
            KeyState::Retired => false,
        };
        if retire {
            k.state = KeyState::Retired;
            k.retired_at = Some(now);
            delete.push(k.kid.clone());
        }
    }
    let mut fresh = fresh.into_iter();
    let (active, next) = (fresh.next(), fresh.next());
    let new_active = active.as_ref().map(|j| j.kid.clone());
    let next_kid = next.as_ref().map(|j| j.kid.clone());
    target
        .keys
        .extend(active.map(|j| key(j, KeyState::Active, now)));
    target
        .keys
        .extend(next.map(|j| key(j, KeyState::Next, now)));
    Plan {
        target,
        new_active,
        retiring_kid,
        next_kid,
        delete,
    }
}

/// The scheduled rotation (spec §2.6): `next`, published for a day already, becomes active;
/// the old active key retires after the grace period; one new key becomes `next`.
pub(crate) fn scheduled(current: &RealmConfig, fresh: Vec<PublicJwk>, now: u64) -> Plan {
    let mut target = current.clone();
    let (mut retiring_kid, mut new_active) = (None, None);
    for k in &mut target.keys {
        match k.state {
            KeyState::Active => {
                k.state = KeyState::Retiring;
                k.retiring_at = Some(now);
                retiring_kid = Some(k.kid.clone());
            }
            KeyState::Next => {
                k.state = KeyState::Active;
                k.activated_at = Some(now);
                new_active = Some(k.kid.clone());
            }
            KeyState::Retiring | KeyState::Retired => {}
        }
    }
    let next = fresh.into_iter().next();
    let next_kid = next.as_ref().map(|j| j.kid.clone());
    target
        .keys
        .extend(next.map(|j| key(j, KeyState::Next, now)));
    Plan {
        target,
        new_active,
        retiring_kid,
        next_kid,
        delete: Vec::new(),
    }
}

pub async fn keys_rotate(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    let held = hold(ctx, &a.realm).await?;
    let who = Requester {
        actor: req.actor.clone(),
        request_id: req.id.clone(),
        system: false,
    };
    let retire_now = a.retire_previous_now;
    let change = Change {
        op: "keys.rotate",
        audit_event: "keys.rotated",
        fresh: 2,
        due: &|_, _| true,
        plan: &move |cur, fresh, now| emergency(cur, fresh, retire_now, now),
    };
    let done = key_change::run(ctx, held.id, &who, &req.args, change)
        .await?
        .ok_or_else(|| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "The rotation was not carried out.",
                "Report this as a bug.",
            )
        })?;
    Ok(json!({
        "active_kid": done.new_active,
        "retiring_kid": done.retiring_kid,
        "next_kid": done.next_kid,
    }))
}

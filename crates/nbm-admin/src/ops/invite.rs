//! `invite.create` (contract §6.11): a single-use invitation, shown once as a URL. Not
//! journaled; the invite row and its `invite.created` audit record commit together. The
//! token is never stored, logged or audited: only its SHA-256 reaches the store.
use super::apply::Requester;
use super::commit_op::entry;
use super::realm_op::{hold, ready};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::invite_token::{invite_ttl, new_invite_id, InviteToken};
use crate::timefmt::rfc3339;
use nbm_store::audit::append;
use nbm_store::members::{insert_invite, NewInvite};
use nbm_store::{open_store, OpenMode, RealmConfig, RoleState};
use nbm_types::{pointer_push, text_rule, ErrorCode, NbmError, RealmSlug, RoleName};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    roles: Option<Vec<RoleName>>,
    realm_admin: Option<bool>,
    ttl_seconds: Option<i64>,
    name_hint: Option<String>,
}

/// Every role must be an active role of the configuration, named once.
///
/// # Errors
/// `invalid_value` at `/args/roles/<i>` for the first role that is unknown, disabled or a
/// repeat.
pub(crate) fn check_roles(cfg: &RealmConfig, roles: &[RoleName]) -> Result<(), NbmError> {
    let mut seen = BTreeSet::new();
    for (i, role) in roles.iter().enumerate() {
        let at = || pointer_push("/args/roles", &i.to_string());
        if !seen.insert(role) {
            return Err(NbmError::invalid(
                format!("The role `{role}` is named more than once."),
                "Name each role once.",
            )
            .at(at()));
        }
        let state = cfg.roles.iter().find(|r| &r.name == role).map(|r| r.state);
        let what = match state {
            Some(RoleState::Active) => continue,
            Some(_) => "is disabled",
            None => "does not exist",
        };
        return Err(NbmError::invalid(
            format!(
                "The role `{role}` {what} in this realm; an invite can only grant active roles."
            ),
            "Check the active roles with realm.status, or add the role with realm.apply.",
        )
        .at(at()));
    }
    Ok(())
}

pub async fn invite_create(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    let name_hint = a
        .name_hint
        .as_deref()
        .map(|h| text_rule(h, 1, 64, &pointer_push("/args", "name_hint")))
        .transpose()?;
    let ttl = invite_ttl(a.ttl_seconds)?;
    let roles = a.roles.unwrap_or_default();
    let realm_admin = a.realm_admin.unwrap_or(false);
    let held = hold(ctx, &a.realm).await?;
    let who = Requester {
        actor: req.actor.clone(),
        request_id: req.id.clone(),
        system: false,
    };
    let (paths, clock, id) = (ctx.paths.clone(), ctx.clock.clone(), held.id);
    let out = ctx
        .pool
        .run(move || {
            let now = clock.now();
            let (cfg, _) = ready(&paths, &id, now)?;
            check_roles(&cfg, &roles)?;
            let (token, token_hash) = InviteToken::generate()?;
            let invite_id = new_invite_id()?;
            let expires_at = now.checked_add(ttl).ok_or_else(|| {
                NbmError::new(
                    ErrorCode::Internal,
                    None,
                    "The invite's expiry time overflows.",
                    "Correct the system clock, then retry.",
                )
            })?;
            // The reply is complete before the commit, so nothing after it can fail and
            // lose the token.
            let expires = rfc3339(expires_at)?;
            let reply = json!({"invite_id": invite_id, "url": token.url(&cfg.realm.issuer),
                               "expires_at": expires});
            let details = json!({"invite_id": invite_id, "roles": roles,
                "realm_admin": realm_admin, "expires_at": expires, "for_user_id": null});
            let record = entry(&who, &id, now, "invite.created", details);
            let invite = NewInvite {
                invite_id,
                token_hash,
                roles,
                realm_admin,
                name_hint,
                for_user_id: None,
                created_by: who.actor.clone(),
                created_at: now,
                expires_at,
            };
            let mut store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
            store.write_tx(|tx| {
                insert_invite(tx, &invite)?;
                append(tx, &record).map(drop)
            })?;
            Ok(reply)
        })
        .await;
    drop(held);
    out
}

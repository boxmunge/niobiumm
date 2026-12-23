//! `member.list` (contract §6.12). A read: it takes no lock, as reads never wait for
//! writes. Its result is personal data and is never logged.
use super::read::resolve;
use super::realm_op::ready;
use crate::ctx::Ctx;
use crate::envelope::parse_args;
use crate::timefmt::rfc3339;
use nbm_store::members::{list_members, listing_size, pending_invites};
use nbm_store::{open_store, OpenMode};
use nbm_types::{ErrorCode, NbmError, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};

/// The most members and pending invites one reply carries: the reply is built in memory,
/// and admin's memory is small.
pub const LISTING_MAX: u64 = 10_000;

fn too_many(realm: &RealmSlug, n: u64) -> NbmError {
    NbmError::new(
        ErrorCode::CapExceeded,
        None,
        format!("Realm {realm} has {n} members and pending invites; member.list answers for at most {LISTING_MAX}."),
        "Void pending invites or remove members, then list again.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
}

pub async fn member_list(ctx: &Ctx, args: &Value) -> Result<Value, NbmError> {
    let Args { realm } = parse_args(args)?;
    let (id, _, _) = resolve(ctx, &realm)?;
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    ctx.pool
        .run(move || {
            ready(&paths, &id, now)?;
            let store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
            let listed = store.read_tx(|tx| {
                let n = listing_size(tx, now)?;
                if n > LISTING_MAX {
                    return Ok(Err(n));
                }
                Ok(Ok((list_members(tx)?, pending_invites(tx, now)?)))
            })?;
            let (members, invites) = listed.map_err(|n| too_many(&realm, n))?;
            let members = members
                .into_iter()
                .map(|m| {
                    Ok(json!({
                        "user_id": m.user_id,
                        "display_name": m.display_name,
                        "state": m.state.as_str(),
                        "roles": m.roles,
                        "realm_admin": m.realm_admin,
                        "passkeys": m.passkeys,
                        "last_sign_in_at": m.last_sign_in_at.map(rfc3339).transpose()?,
                        "created_at": rfc3339(m.created_at)?,
                    }))
                })
                .collect::<Result<Vec<_>, NbmError>>()?;
            let invites = invites
                .into_iter()
                .map(|i| {
                    Ok(json!({
                        "invite_id": i.invite_id,
                        "roles": i.roles,
                        "realm_admin": i.realm_admin,
                        "expires_at": rfc3339(i.expires_at)?,
                        "for_user_id": i.for_user_id,
                    }))
                })
                .collect::<Result<Vec<_>, NbmError>>()?;
            Ok(json!({"members": members, "pending_invites": invites}))
        })
        .await
}

//! What an invite redemption does inside the finish transaction: verify, consume the invite,
//! create or update the user, store the passkey, grant what the invite carries (adding only),
//! end the browser's previous session and open the new one. An app enrolment (contract §4.3)
//! is redeemed the same way, for a new member, consuming the enrolment row instead.
use crate::ceremony::engine::{self, Done, FailReason, Failure, Origin};
use crate::ceremony::fresh::Fresh;
use crate::ceremony::rp::{self, tampered};
use crate::log::{Level, Line, Logger};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::stage::{ClaimedActor, CredentialId, FrontEvent, Staged};
use axum::http::HeaderMap;
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::ceremonies::TakenRow;
use nbm_store::credentials::{self, NewCredential};
use nbm_store::enrolments::{self, Outcome};
use nbm_store::members::{self, UserState};
use nbm_store::{enrol, RoleState, StoreError};
use nbm_types::{ClientId, InviteId, NbmError, RealmSlug, RoleName, UserId};
use rusqlite::Transaction;
use serde_json::{json, Value};
use webauthn_rs::prelude::{PasskeyRegistration, Webauthn};
use webauthn_rs_proto::RegisterPublicKeyCredential;

/// What a registration redeems.
pub enum Redeems {
    /// An invite from `/invite`.
    Invite,
    /// App enrolment `invite` of the authorization transaction, for `client`, which may grant
    /// at most `grantable`: its current `enrolment.roles` that are active.
    Enrolment {
        invite: InviteId,
        client: ClientId,
        grantable: Vec<RoleName>,
    },
}

/// What a consumed invite or enrolment grants: the user it was for (a reinvite), its roles
/// and whether it makes a realm admin. `made_at` is when an invite was made.
struct Grant {
    for_user: Option<UserId>,
    roles: Vec<RoleName>,
    realm_admin: bool,
    made_at: Option<i64>,
}

/// Consumes what `p` redeems for `user`; `None` when it is not live, or not the enrolment and
/// client the transaction names.
fn consume(
    tx: &Transaction,
    redeems: &Redeems,
    id: &InviteId,
    user: &UserId,
    now: i64,
) -> Result<Option<Grant>, StoreError> {
    Ok(match redeems {
        Redeems::Invite => enrol::consume(tx, id, user, now)?.map(|i| Grant {
            for_user: i.for_user_id,
            roles: i.roles,
            realm_admin: i.realm_admin,
            made_at: Some(i.created_at),
        }),
        Redeems::Enrolment {
            invite,
            client,
            grantable,
        } => {
            if invite != id {
                return Ok(None);
            }
            enrolments::consume(tx, id, user, Outcome::New, now)?
                .filter(|e| e.client_id == *client)
                .map(|e| Grant {
                    for_user: None,
                    roles: e
                        .roles
                        .into_iter()
                        .filter(|r| grantable.contains(r))
                        .collect(),
                    realm_admin: false,
                    made_at: None,
                })
        }
    })
}

/// Everything a finish decides before its transaction opens.
pub struct Plan {
    redeems: Redeems,
    webauthn: Webauthn,
    credential: RegisterPublicKeyCredential,
    name: String,
    /// The realm's active roles and when each was created.
    active: Vec<(RoleName, u64)>,
    /// The session this finish opens.
    pub fresh: Fresh,
    origin: Origin,
    logger: Logger,
    slug: RealmSlug,
}

/// What a finish request brings to its plan.
pub struct Asked {
    pub redeems: Redeems,
    pub credential: RegisterPublicKeyCredential,
    pub name: String,
    /// The finish route's template, for the log.
    pub route: &'static str,
}

/// Gathers the plan, or the `503` that answers a realm that can't do it.
///
/// # Errors
/// `503` when the relying party, the randomness or the session lookup fails.
pub async fn plan(
    realm: &RealmCtx,
    headers: &HeaderMap,
    rid: &RequestId,
    ip: &ClientIp,
    asked: Asked,
) -> Result<Plan, Response> {
    let unavailable = |e: NbmError| engine::unavailable(realm, asked.route, rid, &e);
    let webauthn = rp::webauthn_for(&realm.config.realm).map_err(unavailable)?;
    let fresh = Fresh::gather(realm, headers).await.map_err(unavailable)?;
    Ok(Plan {
        redeems: asked.redeems,
        webauthn,
        credential: asked.credential,
        name: asked.name,
        active: realm
            .config
            .roles
            .iter()
            .filter(|r| r.state == RoleState::Active)
            .map(|r| (r.name.clone(), r.created_at))
            .collect(),
        fresh,
        origin: Origin::new(realm, ip, rid),
        logger: realm.logger.clone(),
        slug: realm.slug.clone(),
    })
}

/// The registration state and user handle a start stored.
fn stored(blob: &[u8]) -> Result<(PasskeyRegistration, [u8; 16]), StoreError> {
    let v: Value =
        serde_json::from_slice(blob).map_err(|_| tampered("the ceremony state is not JSON"))?;
    let reg = v
        .get("w")
        .and_then(|w| serde_json::from_value(w.clone()).ok())
        .ok_or_else(|| tampered("the ceremony state has no registration"))?;
    let handle = v
        .get("h")
        .and_then(Value::as_str)
        .and_then(|h| URL_SAFE_NO_PAD.decode(h).ok())
        .and_then(|h| <[u8; 16]>::try_from(h).ok())
        .ok_or_else(|| tampered("the ceremony state has no user handle"))?;
    Ok((reg, handle))
}

/// The backup flags the library recorded for the new passkey.
pub(crate) fn backup_flags(passkey: &impl serde::Serialize) -> Result<(bool, bool), StoreError> {
    let v = serde_json::to_value(passkey).map_err(|_| tampered("a passkey does not serialise"))?;
    let flag = |k: &str| v.pointer(&format!("/cred/{k}")).and_then(Value::as_bool);
    flag("backup_eligible")
        .zip(flag("backup_state"))
        .ok_or_else(|| tampered("a passkey does not report its backup flags"))
}

/// The finish effects.
///
/// # Errors
/// A store error, which the engine turns into a `503` after keeping the ceremony consumed.
pub fn run(
    tx: &Transaction,
    row: TakenRow,
    p: Plan,
) -> Result<Result<Done<()>, Failure>, StoreError> {
    let (Some(invite_id), Some(user)) = (row.invite_id, row.user_id) else {
        return Err(tampered("an invite ceremony has no invite or user"));
    };
    let (reg, handle) = stored(&row.state)?;
    let fail = |reason| {
        Ok(Err(Failure {
            reason,
            user_id: Some(user),
        }))
    };
    let passkey = match p.webauthn.finish_passkey_registration(&p.credential, &reg) {
        Ok(k) => k,
        Err(e) => return fail(FailReason::Verify(rp::registration_failure(&e))),
    };
    let now = p.origin.at;
    let Some(invite) = consume(tx, &p.redeems, &invite_id, &user, now)? else {
        return fail(FailReason::InviteGone);
    };
    let mut events = Vec::new();
    let before = if invite.for_user.is_some() {
        let facts = members::user_facts(tx, &user)?
            .ok_or_else(|| tampered("a reinvite names a user who does not exist"))?;
        if facts.state != UserState::Active {
            return fail(FailReason::UserInactive);
        }
        enrol::set_display_name(tx, &user, &p.name, now)?;
        facts.passkeys
    } else {
        enrol::create_user(tx, &user, &handle, &p.name, now)?;
        crate::fault_point!("front.enrol.after_user");
        events.push(FrontEvent::UserCreated { user_id: user });
        0
    };
    let (backup_eligible, backup_state) = backup_flags(&passkey)?;
    let cred_id: Vec<u8> = passkey.cred_id().to_vec();
    let credential_name = rp::default_passkey_name(before.saturating_add(1))?;
    let Some(credential_row) = credentials::insert(
        tx,
        &NewCredential {
            user_id: user,
            credential_id: cred_id.clone(),
            passkey: serde_json::to_vec(&passkey)
                .map_err(|_| tampered("a passkey does not serialise"))?,
            name: credential_name.clone(),
            backup_eligible,
            backup_state,
            now,
        },
    )?
    else {
        return fail(FailReason::Duplicate);
    };
    let credential_id = CredentialId::parse(&URL_SAFE_NO_PAD.encode(&cred_id))
        .map_err(|_| tampered("a credential id is out of bounds"))?;
    events.push(FrontEvent::CredentialAdded {
        user_id: user,
        credential_id,
    });
    // A role is granted only while active, and an invite only grants a role that existed
    // when the invite was made (not a later role that reuses a purged role's name).
    let grantable = |r: &RoleName| {
        p.active.iter().any(|(name, created)| {
            name == r
                && invite
                    .made_at
                    .is_none_or(|made| i64::try_from(*created).is_ok_and(|c| c <= made))
        })
    };
    let (roles, skipped): (Vec<_>, Vec<_>) = invite.roles.iter().cloned().partition(grantable);
    if !skipped.is_empty() {
        p.logger.emit(
            Line::new(
                Level::Warn,
                "invite_role_skipped",
                "an invite named roles that are not active, or not the roles it was made for; they were skipped",
            )
            .realm(&p.slug),
        );
    }
    let granted = enrol::grant(tx, &user, &roles, invite.realm_admin, now)?;
    let enrolment = match &p.redeems {
        Redeems::Enrolment { client, .. } => Some(*client),
        Redeems::Invite => None,
    };
    events.extend(
        granted
            .roles_added
            .into_iter()
            .map(|role| FrontEvent::RoleAssigned {
                user_id: user,
                role,
                enrolment,
            }),
    );
    if granted.admin_granted {
        events.push(FrontEvent::RealmAdminGranted { user_id: user });
    }
    let (ended, mut audit) = p
        .fresh
        .open(tx, &p.origin, user, credential_row, backup_eligible)?;
    let redeemed =
        json!({"invite_id": invite_id.to_string(), "new_user": invite.for_user.is_none()});
    audit.push(p.origin.entry("invite.redeemed", Some(user), redeemed));
    audit.push(p.origin.entry(
        "credential.added",
        Some(user),
        json!({"name": credential_name}),
    ));
    if let Redeems::Enrolment { client, .. } = &p.redeems {
        let details = json!({"client_id": client.to_string(), "outcome": Outcome::New.as_str()});
        let target = Some(invite_id.to_string());
        audit.push(
            p.origin
                .entry_for(Some(user), "enrolment.consumed", target, details),
        );
    }
    Ok(Ok(Done {
        value: (),
        events: events
            .into_iter()
            .map(|event| Staged {
                event,
                actor: ClaimedActor::User(user),
            })
            .chain(ended)
            .collect(),
        audit,
    }))
}

#[cfg(test)]
#[path = "redeem_tests.rs"]
mod tests;

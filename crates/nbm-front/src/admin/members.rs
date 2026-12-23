//! The per-member admin actions (spec §9): roles, the admin flag, disable and enable, and
//! sign out everywhere. The reinvite is in [`super::reinvite`]. Each is a JSON `POST` run
//! through [`write::run`]; the R27 guards are `nbm_store::member_admin`'s, shared with the
//! admin socket, and each write stages what the socket journals for the same change.
use super::write::{self, AuditDraft, Deny, Effect, Outcome};
use crate::ceremony::api::{self, JsonBody};
use crate::cookies::FormPurpose;
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use crate::stage::{FrontEvent, RevokeReason};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use nbm_store::config::RoleState;
use nbm_store::member_admin::{self, HoldingIds, Refusal};
use nbm_store::members;
use nbm_store::sessions::{self, EndReason, EndScope};
use nbm_store::StoreError;
use nbm_types::{RoleName, UserId};
use rusqlite::Transaction;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const ROLES_ROUTE: &str = "/r/{realm}/admin/members/roles";
const ADMIN_ROUTE: &str = "/r/{realm}/admin/members/admin";
const STATE_ROUTE: &str = "/r/{realm}/admin/members/state";
const EVERYWHERE_ROUTE: &str = "/r/{realm}/admin/members/sign-out-everywhere";

/// A request body carrying the admin form token.
pub(super) trait Form: DeserializeOwned {
    fn token(&self) -> &str;
}

macro_rules! form {
    ($t:ty) => {
        impl Form for $t {
            fn token(&self) -> &str {
                &self.form_token
            }
        }
    };
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MemberReq {
    form_token: String,
    pub(super) user_id: UserId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolesReq {
    form_token: String,
    user_id: UserId,
    roles: Vec<RoleName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminReq {
    form_token: String,
    user_id: UserId,
    realm_admin: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Wanted {
    Active,
    Disabled,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateReq {
    form_token: String,
    user_id: UserId,
    state: Wanted,
}

form!(MemberReq);
form!(RolesReq);
form!(AdminReq);
form!(StateReq);

/// The parsed body, once its admin form token checks out against the session cookie.
pub(super) fn accept<T: Form>(
    state: &AppState,
    realm: &RealmCtx,
    session: &SessionCtx,
    headers: &HeaderMap,
    body: &JsonBody,
) -> Result<T, Response> {
    let req: T = api::parse(&body.0)?;
    let cookie = Some(session.cookie.as_str());
    api::guard(
        state.mac(),
        realm,
        headers,
        FormPurpose::Admin,
        cookie,
        req.token(),
    )?;
    Ok(req)
}

/// The member's page: where a write sends the admin next by default.
pub(super) fn member_page(realm: &RealmCtx, user: &UserId) -> String {
    format!("/r/{}/admin/members/{user}", realm.slug)
}

/// The refusal for `r`, naming the member as the realm has them (no name for no member).
pub(super) fn refused<T>(
    tx: &Transaction,
    user: &UserId,
    r: Refusal,
) -> Result<Outcome<T>, StoreError> {
    let name = members::user_facts(tx, user)?.map_or_else(String::new, |f| f.display_name);
    Ok(Err(Deny::Refused(r, name)))
}

/// The lines the socket journals for holdings a disable or reinvite ended, in its order.
pub(super) fn holding_events(
    user: UserId,
    ended: &HoldingIds,
    reason: RevokeReason,
) -> Vec<FrontEvent> {
    let sessions = ended
        .sids
        .iter()
        .map(|&sid| FrontEvent::SessionEnded { user_id: user, sid });
    let families = ended
        .gids
        .iter()
        .map(|&gid| FrontEvent::FamilyRevoked { gid, reason });
    let invites = ended
        .invites
        .iter()
        .map(|&invite_id| FrontEvent::InviteVoided { invite_id });
    sessions.chain(families).chain(invites).collect()
}

pub(super) fn draft(event: &'static str, user: &UserId, details: Value) -> AuditDraft {
    AuditDraft {
        event,
        target: user.to_string(),
        details,
    }
}

/// An effect that leaves the actor signed in.
pub(super) fn effect<T>(value: T, events: Vec<FrontEvent>, audits: Vec<AuditDraft>) -> Effect<T> {
    Effect {
        value,
        events,
        audits,
        ended_own_session: false,
    }
}

/// The realm's assignable roles, or `RoleInvalid` when `roles` names one twice or names any
/// role that isn't active.
pub(super) fn wanted_roles(
    realm: &RealmCtx,
    roles: Vec<RoleName>,
) -> Result<(BTreeSet<RoleName>, BTreeSet<RoleName>), Deny> {
    let assignable: BTreeSet<RoleName> = realm
        .config
        .roles
        .iter()
        .filter(|r| r.state == RoleState::Active)
        .map(|r| r.name.clone())
        .collect();
    let mut wanted = BTreeSet::new();
    for r in roles {
        if !assignable.contains(&r) || !wanted.insert(r) {
            return Err(Deny::RoleInvalid);
        }
    }
    Ok((wanted, assignable))
}

fn role_names(roles: &[RoleName]) -> Value {
    roles.iter().map(RoleName::as_str).collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn roles(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: RolesReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (wanted, assignable) = match wanted_roles(&realm, req.roles) {
        Ok(w) => w,
        Err(d) => return write::refusal(&realm, d),
    };
    let user = req.user_id;
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        ROLES_ROUTE,
        move |tx, _, now| {
            let change = match member_admin::set_roles(tx, &user, &wanted, &assignable, now)? {
                Ok(c) => c,
                Err(r) => return refused(tx, &user, r),
            };
            let added = change.added.iter().map(|role| FrontEvent::RoleAssigned {
                user_id: user,
                role: role.clone(),
            });
            let removed = change
                .removed
                .iter()
                .map(|role| FrontEvent::RoleUnassigned {
                    user_id: user,
                    role: role.clone(),
                });
            let events = added.chain(removed).collect();
            let mut audits = Vec::new();
            if !change.added.is_empty() {
                let details = json!({"roles": role_names(&change.added)});
                audits.push(draft("role.assigned", &user, details));
            }
            if !change.removed.is_empty() {
                let details = json!({"roles": role_names(&change.removed)});
                audits.push(draft("role.unassigned", &user, details));
            }
            Ok(Ok(effect((), events, audits)))
        },
    )
    .await;
    match done {
        Ok(e) => write::reply(&realm, member_page(&realm, &user), e.ended_own_session),
        Err(r) => r,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn admin_flag(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: AdminReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (user, on) = (req.user_id, req.realm_admin);
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        ADMIN_ROUTE,
        move |tx, actor, now| {
            let changed = match member_admin::set_realm_admin(tx, &user, on, now)? {
                Ok(c) => c,
                Err(r) => return refused(tx, &user, r),
            };
            // Revoking your own flag leaves you a member: your account page, not this one.
            let self_revoked = !on && actor.user_id == user;
            if !changed {
                return Ok(Ok(effect(self_revoked, Vec::new(), Vec::new())));
            }
            if on {
                let event = FrontEvent::RealmAdminGranted { user_id: user };
                let audit = draft("realm_admin.granted", &user, json!({}));
                return Ok(Ok(effect(self_revoked, vec![event], vec![audit])));
            }
            // The invites they minted as a realm admin go with the flag.
            let voided = member_admin::void_created_invites(tx, &user, now)?;
            let mut events = vec![FrontEvent::RealmAdminRevoked { user_id: user }];
            events.extend(
                voided
                    .iter()
                    .map(|&invite_id| FrontEvent::InviteVoided { invite_id }),
            );
            let audit = draft("realm_admin.revoked", &user, json!({}));
            Ok(Ok(effect(self_revoked, events, vec![audit])))
        },
    )
    .await;
    match done {
        Ok(e) => {
            let next = if e.value {
                format!("/r/{}/account", realm.slug)
            } else {
                member_page(&realm, &user)
            };
            write::reply(&realm, next, e.ended_own_session)
        }
        Err(r) => r,
    }
}

fn disable(
    tx: &Transaction,
    actor_sid: nbm_types::Ulid,
    user: UserId,
    now: i64,
) -> Result<Outcome<()>, StoreError> {
    let done = match member_admin::disable(tx, &user, now)? {
        Ok(d) => d,
        Err(r) => return refused(tx, &user, r),
    };
    let ended = &done.ended;
    let mut events = Vec::new();
    let details = json!({
        "sessions_ended": ended.sids.len(),
        "families_revoked": ended.gids.len(),
        "invites_voided": ended.invites.len(),
    });
    // Disabling a disabled member records no `user.disabled`. Anything it still held is
    // ended and audited as the socket's recovery sweep does it (spec §12).
    let audits = if done.changed {
        events.push(FrontEvent::UserDisabled { user_id: user });
        vec![draft("user.disabled", &user, details)]
    } else if ended.is_empty() {
        Vec::new()
    } else {
        vec![draft("user.holdings_ended", &user, details)]
    };
    events.extend(holding_events(user, ended, RevokeReason::UserDisabled));
    Ok(Ok(Effect {
        ended_own_session: ended.sids.contains(&actor_sid),
        ..effect((), events, audits)
    }))
}

fn enable(tx: &Transaction, user: UserId, now: i64) -> Result<Outcome<()>, StoreError> {
    match member_admin::enable(tx, &user, now)? {
        Ok(true) => Ok(Ok(effect(
            (),
            vec![FrontEvent::UserEnabled { user_id: user }],
            vec![draft("user.enabled", &user, json!({}))],
        ))),
        Ok(false) => Ok(Ok(effect((), Vec::new(), Vec::new()))),
        Err(r) => refused(tx, &user, r),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn member_state(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: StateReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (user, wanted) = (req.user_id, req.state);
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        STATE_ROUTE,
        move |tx, actor, now| match wanted {
            Wanted::Disabled => disable(tx, actor.public_sid, user, now),
            Wanted::Active => enable(tx, user, now),
        },
    )
    .await;
    match done {
        Ok(e) => write::reply(&realm, member_page(&realm, &user), e.ended_own_session),
        Err(r) => r,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn sign_out_everywhere(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: MemberReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let user = req.user_id;
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        EVERYWHERE_ROUTE,
        move |tx, actor, now| {
            if members::user_facts(tx, &user)?.is_none() {
                return refused(tx, &user, Refusal::NoSuchMember);
            }
            let reason = EndReason::SignoutEverywhere;
            let ended = sessions::end(tx, EndScope::User(&user), reason, now)?;
            // A member with nothing live: nothing happened, so nothing is recorded.
            if ended.sids.is_empty() && ended.families_revoked == 0 {
                return Ok(Ok(effect((), Vec::new(), Vec::new())));
            }
            let details = json!({
                "sessions_ended": ended.sids.len(),
                "families_revoked": ended.families_revoked,
            });
            // One event for the whole act; what it ended rides along unstaged.
            Ok(Ok(Effect {
                ended_own_session: ended.sids.contains(&actor.public_sid),
                ..effect(
                    (),
                    vec![FrontEvent::SignoutEverywhere { user_id: user }],
                    vec![draft("signout.everywhere", &user, details)],
                )
            }))
        },
    )
    .await;
    match done {
        Ok(e) => write::reply(&realm, member_page(&realm, &user), e.ended_own_session),
        Err(r) => r,
    }
}

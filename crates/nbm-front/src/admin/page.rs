//! The admin page and the per-member page (spec §9): one store read for the actor's
//! facts, the members, the pending invites and the recent audit rows, then the page. A signed-in
//! member who is not an active realm admin gets the `403` notice; no write happens here.
use super::invites::NAME_HINT_MAX;
use crate::ceremony::ADMIN_JS;
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::pages::activity::lines;
use crate::pages::msg::Msg;
use crate::pages::{respond, AdminMemberView, AdminTokens, AdminView, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use nbm_store::audit::{self, AuditRow};
use nbm_store::config::RoleState;
use nbm_store::member_admin::{self, InviteView};
use nbm_store::members::{self, MemberRow, UserState};
use nbm_types::{NbmError, RoleName, UserId};
use std::collections::BTreeMap;

/// How many audit rows the page lists.
const RECENT_ACTIVITY: u32 = 100;

/// What both pages need from the store, read together.
struct Loaded {
    is_admin: bool,
    members: Vec<MemberRow>,
    invites: Vec<InviteView>,
    audit: Vec<AuditRow>,
}

/// The messages the admin script reads: the shared ceremony script's, then the confirm and
/// link copy of `admin.js`.
pub(super) const ADMIN_MSGS: &[Msg] = &[
    Msg::MsgNetwork,
    Msg::MsgUnexpected,
    Msg::MsgUnsupported,
    Msg::MsgCancelled,
    Msg::MsgReauthConfirmed,
    Msg::MsgPressAgain,
    Msg::MsgAlreadyOnDevice,
    Msg::AdminConfirmDisable,
    Msg::AdminConfirmDisableSelf,
    Msg::AdminConfirmReinvite,
    Msg::AdminConfirmReinviteSelf,
    Msg::AdminConfirmSignout,
    Msg::AdminConfirmSignoutSelf,
    Msg::AdminConfirmCancel,
    Msg::AdminLinkOnce,
    Msg::AdminLinkCopy,
    Msg::AdminLinkCopied,
    Msg::AdminLinkDone,
];

async fn load(realm: &RealmCtx, actor: UserId, with_audit: bool) -> Result<Loaded, NbmError> {
    let now = realm.clock.now();
    realm
        .store
        .read(move |tx| {
            let is_admin = members::user_facts(tx, &actor)?
                .is_some_and(|f| f.state == UserState::Active && f.realm_admin);
            if !is_admin {
                return Ok(Loaded {
                    is_admin,
                    members: Vec::new(),
                    invites: Vec::new(),
                    audit: Vec::new(),
                });
            }
            Ok(Loaded {
                is_admin,
                members: members::list_members(tx)?,
                invites: member_admin::pending_invite_views(tx, now)?,
                audit: if with_audit {
                    audit::recent(tx, RECENT_ACTIVITY)?
                } else {
                    Vec::new()
                },
            })
        })
        .await
}

fn issue_tokens(state: &AppState, realm: &RealmCtx, cookie: &str) -> Result<AdminTokens, NbmError> {
    let bound = BoundCookie::new(cookie)?;
    let of = |purpose| {
        FormToken::issue(
            state.mac(),
            purpose,
            &realm.realm_id,
            bound,
            realm.clock.now(),
        )
    };
    Ok(AdminTokens {
        admin: of(FormPurpose::Admin),
        reauth_start: of(FormPurpose::ReauthStart),
        reauth_finish: of(FormPurpose::ReauthFinish),
    })
}

fn unavailable(realm: &RealmCtx, route: &'static str, e: &NbmError, ctx: &PageCtx) -> Response {
    realm.logger.emit(
        Line::new(
            Level::Error,
            "admin_page_unavailable",
            format!("an admin page could not be built: {}", e.message),
        )
        .route(route)
        .realm(&realm.slug),
    );
    respond(
        &Page::Error(StatusCode::SERVICE_UNAVAILABLE),
        ctx,
        &realm.logger,
    )
}

fn not_admin(realm: &RealmCtx, ctx: &PageCtx) -> Response {
    let page = Page::Notice {
        status: StatusCode::FORBIDDEN,
        marker: "not-admin",
        title: Msg::AdminNotAdminTitle,
        text: Msg::AdminNotAdminText,
    };
    respond(&page, ctx, &realm.logger)
}

fn active_roles(realm: &RealmCtx) -> Vec<RoleName> {
    realm
        .config
        .roles
        .iter()
        .filter(|r| r.state == RoleState::Active)
        .map(|r| r.name.clone())
        .collect()
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ctx: PageCtx,
) -> Response {
    const ROUTE: &str = "/r/{realm}/admin";
    let loaded = match load(&realm, session.user_id, true).await {
        Ok(l) => l,
        Err(e) => return unavailable(&realm, ROUTE, &e, &ctx),
    };
    if !loaded.is_admin {
        return not_admin(&realm, &ctx);
    }
    let names: BTreeMap<String, String> = loaded
        .members
        .iter()
        .map(|m| (m.user_id.to_string(), m.display_name.clone()))
        .collect();
    let built = lines(&loaded.audit, &realm.realm_id.to_string(), &names).and_then(|activity| {
        Ok(AdminView {
            tokens: issue_tokens(&state, &realm, &session.cookie)?,
            members: loaded.members,
            invites: loaded.invites,
            activity,
            active_roles: active_roles(&realm),
            hint_max: NAME_HINT_MAX,
            recent_until: session.recent_until(),
            script: ADMIN_JS,
            script_msgs: ADMIN_MSGS,
        })
    });
    match built {
        Ok(view) => respond(&Page::Admin(view), &ctx, &realm.logger),
        Err(e) => unavailable(&realm, ROUTE, &e, &ctx),
    }
}

pub(super) async fn member_page(
    State(state): State<AppState>,
    Path((_realm, user_id)): Path<(String, String)>,
    realm: RealmCtx,
    session: SessionCtx,
    ctx: PageCtx,
) -> Response {
    const ROUTE: &str = "/r/{realm}/admin/members/{user_id}";
    let loaded = match load(&realm, session.user_id, false).await {
        Ok(l) => l,
        Err(e) => return unavailable(&realm, ROUTE, &e, &ctx),
    };
    if !loaded.is_admin {
        return not_admin(&realm, &ctx);
    }
    let not_found = || respond(&Page::Error(StatusCode::NOT_FOUND), &ctx, &realm.logger);
    let Ok(user) = UserId::parse(&user_id) else {
        return not_found();
    };
    let Some(member) = loaded.members.into_iter().find(|m| m.user_id == user) else {
        return not_found();
    };
    let tokens = match issue_tokens(&state, &realm, &session.cookie) {
        Ok(t) => t,
        Err(e) => return unavailable(&realm, ROUTE, &e, &ctx),
    };
    let view = AdminMemberView {
        tokens,
        member,
        active_roles: active_roles(&realm),
        pending_reinvite: loaded
            .invites
            .into_iter()
            .find(|i| i.for_user_id == Some(user)),
        is_self: user == session.user_id,
        recent_until: session.recent_until(),
        script: ADMIN_JS,
        script_msgs: ADMIN_MSGS,
    };
    respond(&Page::AdminMember(view), &ctx, &realm.logger)
}

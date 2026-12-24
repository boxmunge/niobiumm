//! The admin page and the per-member page (spec §9): one store read for the actor's
//! facts, the members, the pending invites and the recent audit rows, then the page. A signed-in
//! member who is not an active realm admin gets the `403` notice; no write happens here.
use super::invites::NAME_HINT_MAX;
use crate::ceremony::ADMIN_JS;
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::source_share::ShareTicket;
use crate::pages::activity::lines;
use crate::pages::msg::Msg;
use crate::pages::{respond, AdminMemberView, AdminPaging, AdminTokens, AdminView, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use nbm_store::audit::{self, AuditRow};
use nbm_store::config::RoleState;
use nbm_store::member_pages::{self, InviteView, MemberQuery};
use nbm_store::members::{self, MemberRow, UserState};
use nbm_types::{InviteId, NbmError, RoleName, UserId};
use std::collections::{BTreeMap, BTreeSet};

/// How many audit rows the page lists.
const RECENT_ACTIVITY: u32 = 100;
/// How many members, and how many pending invitations, one admin page lists.
pub(crate) const PAGE_ROWS: u32 = 50;
/// The longest member search, in characters.
pub(crate) const SEARCH_MAX: usize = 64;

/// Which part of the lists the admin page shows: from `?after=` (members) and
/// `?invites_after=` (invitations), and the member search `?q=`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Window {
    pub after: Option<UserId>,
    pub invites_after: Option<InviteId>,
    pub search: Option<String>,
}

impl Window {
    /// The window a query string asks for; `None` for an unknown or repeated key, an id that
    /// does not parse or a search that is too long.
    pub(crate) fn parse(query: Option<&str>) -> Option<Self> {
        let mut w = Self::default();
        let mut seen = BTreeSet::new();
        for (k, v) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
            if !seen.insert(k.clone()) {
                return None;
            }
            match k.as_ref() {
                "after" => w.after = Some(UserId::parse(&v).ok()?),
                "invites_after" => w.invites_after = Some(InviteId::parse(&v).ok()?),
                "q" => {
                    let q = v.trim();
                    if q.chars().count() > SEARCH_MAX {
                        return None;
                    }
                    w.search = (!q.is_empty()).then(|| q.to_owned());
                }
                _ => return None,
            }
        }
        Some(w)
    }
}

/// What both pages need from the store, read together.
struct Loaded {
    is_admin: bool,
    members: Vec<MemberRow>,
    invites: Vec<InviteView>,
    audit: Vec<AuditRow>,
    /// The display names the activity list and the invitation titles mention.
    names: BTreeMap<UserId, String>,
}

impl Loaded {
    fn none(is_admin: bool) -> Self {
        Self {
            is_admin,
            members: Vec::new(),
            invites: Vec::new(),
            audit: Vec::new(),
            names: BTreeMap::new(),
        }
    }
}

/// Every member id an audit row or an invitation mentions.
fn mentioned<'a>(audit: &'a [AuditRow], invites: &'a [InviteView]) -> Vec<UserId> {
    let in_audit = audit.iter().flat_map(|r| {
        [
            r.actor_id.as_deref(),
            r.target.as_deref(),
            r.member_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|id| UserId::parse(id).ok())
    });
    in_audit
        .chain(invites.iter().filter_map(|i| i.for_user_id))
        .collect()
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
    Msg::AdminLinkWithheld,
];

/// The admin page's reads: one page of members and of invitations (one row more than shown,
/// to learn whether there is a next page), the recent activity and the names it mentions.
async fn load(realm: &RealmCtx, actor: UserId, w: Window) -> Result<Loaded, NbmError> {
    let now = realm.clock.now();
    realm
        .store
        .read(move |tx| {
            if !is_admin(tx, &actor)? {
                return Ok(Loaded::none(false));
            }
            let query = MemberQuery {
                after: w.after,
                name: w.search,
                limit: PAGE_ROWS.saturating_add(1),
            };
            let members = member_pages::members_page(tx, &query)?;
            let invites = member_pages::pending_invites_page(
                tx,
                now,
                w.invites_after.as_ref(),
                PAGE_ROWS.saturating_add(1),
            )?;
            let audit = audit::recent(tx, RECENT_ACTIVITY)?;
            let names = member_pages::display_names(tx, &mentioned(&audit, &invites))?;
            Ok(Loaded {
                is_admin: true,
                members,
                invites,
                audit,
                names,
            })
        })
        .await
}

/// The member page's reads: the one member, by key, and a new invitation pending for them.
/// `None` (an id that does not parse) reads only whether the actor is an admin.
async fn load_member(
    realm: &RealmCtx,
    actor: UserId,
    user: Option<UserId>,
) -> Result<Loaded, NbmError> {
    let now = realm.clock.now();
    realm
        .store
        .read(move |tx| {
            if !is_admin(tx, &actor)? {
                return Ok(Loaded::none(false));
            }
            let mut loaded = Loaded::none(true);
            let Some(user) = user else {
                return Ok(loaded);
            };
            loaded.members = member_pages::member_by_id(tx, &user)?.into_iter().collect();
            loaded.invites = member_pages::pending_invite_for(tx, now, &user)?
                .into_iter()
                .collect();
            Ok(loaded)
        })
        .await
}

fn is_admin(tx: &rusqlite::Transaction, actor: &UserId) -> Result<bool, nbm_store::StoreError> {
    Ok(members::user_facts(tx, actor)?
        .is_some_and(|f| f.state == UserState::Active && f.realm_admin))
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

/// Counts the largest answer against the request's share before a page is built, once the
/// member is known to be an admin; `Some` (any answer: the share layer replaces it with `503`)
/// when the answer bytes are taken.
fn reserve(ticket: &ShareTicket, realm: &RealmCtx) -> Option<Response> {
    ticket
        .reserve_largest_answer(realm.realm_id)
        .is_err()
        .then(|| StatusCode::SERVICE_UNAVAILABLE.into_response())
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

/// The rows past the first `PAGE_ROWS`, which only say there is a next page.
fn split_page<T>(mut rows: Vec<T>) -> (Vec<T>, bool) {
    let shown = usize::try_from(PAGE_ROWS).unwrap_or(usize::MAX);
    let more = rows.len() > shown;
    rows.truncate(shown);
    (rows, more)
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    RawQuery(query): RawQuery,
    Extension(ticket): Extension<ShareTicket>,
    realm: RealmCtx,
    session: SessionCtx,
    ctx: PageCtx,
) -> Response {
    const ROUTE: &str = "/r/{realm}/admin";
    let Some(window) = Window::parse(query.as_deref()) else {
        return respond(&Page::Error(StatusCode::BAD_REQUEST), &ctx, &realm.logger);
    };
    let loaded = match load(&realm, session.user_id, window.clone()).await {
        Ok(l) => l,
        Err(e) => return unavailable(&realm, ROUTE, &e, &ctx),
    };
    if !loaded.is_admin {
        return not_admin(&realm, &ctx);
    }
    if let Some(busy) = reserve(&ticket, &realm) {
        return busy;
    }
    let names: BTreeMap<String, String> = loaded
        .names
        .iter()
        .map(|(id, name)| (id.to_string(), name.clone()))
        .collect();
    let (members, more_members) = split_page(loaded.members);
    let (invites, more_invites) = split_page(loaded.invites);
    let paging = AdminPaging {
        search: window.search.clone(),
        paged: window.after.is_some() || window.invites_after.is_some(),
        next_members: more_members
            .then(|| members.last().map(|m| m.user_id))
            .flatten(),
        next_invites: more_invites
            .then(|| invites.last().map(|i| i.invite_id))
            .flatten(),
    };
    let built = lines(&loaded.audit, &realm.realm_id.to_string(), &names).and_then(|activity| {
        Ok(AdminView {
            tokens: issue_tokens(&state, &realm, &session.cookie)?,
            members,
            invites,
            names: loaded.names,
            paging,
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
    Extension(ticket): Extension<ShareTicket>,
    realm: RealmCtx,
    session: SessionCtx,
    ctx: PageCtx,
) -> Response {
    const ROUTE: &str = "/r/{realm}/admin/members/{user_id}";
    let not_found = || respond(&Page::Error(StatusCode::NOT_FOUND), &ctx, &realm.logger);
    // A user id that does not parse names nobody; the admin check still comes first.
    let user = UserId::parse(&user_id).ok();
    let loaded = match load_member(&realm, session.user_id, user).await {
        Ok(l) => l,
        Err(e) => return unavailable(&realm, ROUTE, &e, &ctx),
    };
    if !loaded.is_admin {
        return not_admin(&realm, &ctx);
    }
    if let Some(busy) = reserve(&ticket, &realm) {
        return busy;
    }
    let (Some(user), Some(member)) = (user, loaded.members.into_iter().next()) else {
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
        pending_reinvite: loaded.invites.into_iter().next(),
        is_self: user == session.user_id,
        recent_until: session.recent_until(),
        script: ADMIN_JS,
        script_msgs: ADMIN_MSGS,
    };
    respond(&Page::AdminMember(view), &ctx, &realm.logger)
}

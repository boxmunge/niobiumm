//! The admin page and the per-member page (spec §9): server-rendered, with every
//! control carrying its endpoint, the tokens and the page's copy for the page script as
//! `data-*` attributes. No credential name or id appears here; passkeys are only counted.
use super::activity::ActivityLine;
use super::body::{msgs_json, Body};
use super::chrome::internal;
use super::css::palettes;
use super::format;
use super::msg::Msg;
use super::tpl::{join, render_template, template, Fragment, Slot, Template};
use super::PageCtx;
use nbm_store::member_admin::InviteView;
use nbm_store::members::{MemberRow, UserState};
use nbm_types::{NbmError, RoleName, UserId};
use std::collections::HashMap;

const ADMIN: Template = template!("admin");
const MEMBER: Template = template!("admin_member");
const MEMBER_ROW: Template = template!("admin_member_row");
const INVITE_ROW: Template = template!("admin_invite_row");
const ACTIVITY_ROW: Template = template!("admin_activity_row");
const FLAG: Template = template!("admin_flag");
const ROLE_ON: Template = template!("role_on");
const ROLE_OFF: Template = template!("role_off");
const PALETTE: Template = template!("palette");
const SWATCH: Template = template!("palette_swatch");
const PALETTE_DARK: Template = template!("palette_dark");
const NOTE: Template = template!("account_note");

/// The form tokens the admin pages embed: the write token and the reauth pair.
#[derive(Debug, Clone)]
pub struct AdminTokens {
    pub admin: String,
    pub reauth_start: String,
    pub reauth_finish: String,
}

#[derive(Debug, Clone)]
pub struct AdminView {
    pub tokens: AdminTokens,
    pub members: Vec<MemberRow>,
    pub invites: Vec<InviteView>,
    pub activity: Vec<ActivityLine>,
    pub active_roles: Vec<RoleName>,
    /// The longest invitation name hint the page accepts.
    pub hint_max: usize,
    /// Until when (unix seconds) the session's last authentication counts as recent.
    pub recent_until: i64,
    pub script: &'static str,
    /// The messages the script reads, as the page's `data-msgs` JSON attribute.
    pub script_msgs: &'static [Msg],
}

#[derive(Debug, Clone)]
pub struct AdminMemberView {
    pub tokens: AdminTokens,
    pub member: MemberRow,
    pub active_roles: Vec<RoleName>,
    pub pending_reinvite: Option<InviteView>,
    /// Whether the member is the admin looking at the page.
    pub is_self: bool,
    pub recent_until: i64,
    pub script: &'static str,
    pub script_msgs: &'static [Msg],
}

type Slots = Vec<(&'static str, Slot)>;

fn text(s: impl Into<String>) -> Slot {
    Slot::Text(s.into())
}

fn msg(m: Msg) -> Result<Slot, NbmError> {
    m.text().map(text)
}

fn html(f: Fragment) -> Slot {
    Slot::Html(f)
}

fn empty() -> Fragment {
    Fragment::trusted(String::new())
}

fn note(m: Msg) -> Result<Fragment, NbmError> {
    render_template(&NOTE, &[("text", msg(m)?)])
}

fn yes_no(b: bool) -> Msg {
    if b {
        Msg::AdminYes
    } else {
        Msg::AdminNo
    }
}

fn state_msg(s: UserState) -> Msg {
    match s {
        UserState::Active => Msg::AdminStateActive,
        UserState::Disabled => Msg::AdminStateDisabled,
    }
}

fn roles_text(roles: &[RoleName]) -> Result<String, NbmError> {
    if roles.is_empty() {
        return Msg::AdminRolesNone.text().map(str::to_owned);
    }
    Ok(roles
        .iter()
        .map(RoleName::as_str)
        .collect::<Vec<_>>()
        .join(", "))
}

fn passkeys(m: &MemberRow) -> Result<String, NbmError> {
    format::count(
        m.passkeys,
        Msg::AdminPasskeyCountOne,
        Msg::AdminPasskeyCountOther,
    )
}

fn last_sign_in(m: &MemberRow) -> Result<String, NbmError> {
    match m.last_sign_in_at {
        Some(at) => format::date(at),
        None => Msg::AdminNever.text().map(str::to_owned),
    }
}

/// The slots the page's script root carries: copy, the tokens and the reauth endpoints.
fn script_root(
    tokens: &AdminTokens,
    recent_until: i64,
    msgs: &'static [Msg],
    ctx: &PageCtx,
    slug: &str,
) -> Result<Slots, NbmError> {
    let url = |path: &str| text(format!("/r/{slug}/account/{path}"));
    Ok(vec![
        ("msgs", msgs_json(msgs, ctx)?),
        ("admin_token", text(&tokens.admin)),
        ("recent_until", text(recent_until.to_string())),
        ("reauth_start_url", url("reauth/start")),
        ("reauth_finish_url", url("reauth/finish")),
        ("reauth_start_token", text(&tokens.reauth_start)),
        ("reauth_finish_token", text(&tokens.reauth_finish)),
    ])
}

fn role_boxes(active: &[RoleName], held: &[RoleName]) -> Result<Fragment, NbmError> {
    let boxes = active.iter().map(|r| {
        let tpl = if held.contains(r) {
            &ROLE_ON
        } else {
            &ROLE_OFF
        };
        render_template(tpl, &[("name", text(r.as_str()))])
    });
    Ok(join(boxes.collect::<Result<Vec<_>, _>>()?))
}

fn member_row(m: &MemberRow, slug: &str) -> Result<Fragment, NbmError> {
    render_template(
        &MEMBER_ROW,
        &[
            ("name", text(&m.display_name)),
            ("state", msg(state_msg(m.state))?),
            ("roles", text(roles_text(&m.roles)?)),
            ("admin", msg(yes_no(m.realm_admin))?),
            ("passkeys", text(passkeys(m)?)),
            ("last_sign_in", text(last_sign_in(m)?)),
            (
                "href",
                text(format!("/r/{slug}/admin/members/{}", m.user_id)),
            ),
            ("manage", msg(Msg::AdminManage)?),
        ],
    )
}

/// A new invitation for a member no longer listed (removed since) names them as the activity
/// list does an unknown actor.
fn invite_row(
    i: &InviteView,
    names: &HashMap<UserId, &str>,
    slug: &str,
) -> Result<Fragment, NbmError> {
    let title = match (&i.name_hint, &i.for_user_id) {
        (Some(hint), _) => hint.clone(),
        (None, Some(user)) => {
            let who = match names.get(user) {
                Some(name) => *name,
                None => Msg::ActivitySomeone.text()?,
            };
            Msg::AdminInvitesForMember.fill(&[("member", who)])?
        }
        (None, None) => Msg::AdminInvitesUnnamed.text()?.to_owned(),
    };
    let admin = if i.realm_admin {
        render_template(&FLAG, &[("text", msg(Msg::AdminInviteAdminLabel)?)])?
    } else {
        empty()
    };
    let expires = Msg::AdminInvitesExpires.fill(&[("date", &format::date(i.expires_at)?)])?;
    let id = i.invite_id.to_string();
    render_template(
        &INVITE_ROW,
        &[
            ("invite", text(&id)),
            ("title", text(title)),
            ("roles", text(roles_text(&i.roles)?)),
            ("admin", html(admin)),
            ("expires", text(expires)),
            ("revoke", msg(Msg::AdminInvitesRevoke)?),
            ("url", text(format!("/r/{slug}/admin/invites/revoke"))),
        ],
    )
}

fn activity_row(a: &ActivityLine) -> Result<Fragment, NbmError> {
    render_template(
        &ACTIVITY_ROW,
        &[
            ("when", text(format::date_time(a.at)?)),
            ("text", text(&a.text)),
        ],
    )
}

const SWATCH_KINDS: [(&str, Msg); 6] = [
    ("accent", Msg::AdminPaletteAccent),
    ("accent-text", Msg::AdminPaletteAccentText),
    ("bg", Msg::AdminPaletteBackground),
    ("surface", Msg::AdminPaletteSurface),
    ("text", Msg::AdminPaletteText),
    ("muted", Msg::AdminPaletteMutedText),
];

/// The realm's palette as its pages use it: the light colours as swatches with their
/// hex values, and the dark colours, when the pages have them, as text. The swatches paint
/// with the light colours in either scheme (`--nbm-light-*`), so each matches its label.
fn palette(ctx: &PageCtx) -> Result<Fragment, NbmError> {
    let cfg = ctx
        .config()
        .ok_or_else(|| internal("the admin page needs a realm look".into()))?;
    let brand = &cfg.realm.brand;
    let (tokens, dark) = palettes(brand);
    let note = match &brand.colors {
        Some(_) => empty(),
        None => note(Msg::AdminPaletteBuiltin)?,
    };
    let swatches = SWATCH_KINDS
        .iter()
        .zip(tokens)
        .map(|((kind, label), hex)| {
            render_template(
                &SWATCH,
                &[
                    ("kind", text(*kind)),
                    ("label", msg(*label)?),
                    ("hex", text(hex)),
                ],
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let dark = match dark {
        Some(d) => render_template(
            &PALETTE_DARK,
            &[
                ("label", msg(Msg::AdminPaletteDark)?),
                ("values", text(d.join(" "))),
            ],
        )?,
        None => empty(),
    };
    render_template(
        &PALETTE,
        &[
            ("heading", msg(Msg::AdminPaletteHeading)?),
            ("note", html(note)),
            ("light", msg(Msg::AdminPaletteLight)?),
            ("swatches", html(join(swatches))),
            ("dark", html(dark)),
        ],
    )
}

fn list<T>(
    items: &[T],
    row: impl Fn(&T) -> Result<Fragment, NbmError>,
    none: Msg,
) -> Result<(Fragment, Fragment), NbmError> {
    if items.is_empty() {
        return Ok((empty(), note(none)?));
    }
    let rows = items.iter().map(row).collect::<Result<Vec<_>, _>>()?;
    Ok((join(rows), empty()))
}

fn realm_slug<'a>(ctx: &'a PageCtx, what: &str) -> Result<&'a str, NbmError> {
    ctx.config()
        .map(|c| c.realm.slug.as_str())
        .ok_or_else(|| internal(format!("{what} needs a realm look")))
}

pub(super) fn admin(view: &AdminView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let slug = realm_slug(ctx, "the admin page")?;
    let mut slots = script_root(&view.tokens, view.recent_until, view.script_msgs, ctx, slug)?;
    let members = view
        .members
        .iter()
        .map(|m| member_row(m, slug))
        .collect::<Result<Vec<_>, _>>()?;
    let names: HashMap<UserId, &str> = view
        .members
        .iter()
        .map(|m| (m.user_id, m.display_name.as_str()))
        .collect();
    let (invites, invites_none) = list(
        &view.invites,
        |i| invite_row(i, &names, slug),
        Msg::AdminInvitesNone,
    )?;
    let (activity, activity_none) = list(&view.activity, activity_row, Msg::AdminActivityNone)?;
    slots.extend([
        ("title", msg(Msg::PageNameAdmin)?),
        ("members_heading", msg(Msg::AdminMembersHeading)?),
        ("col_name", msg(Msg::AdminColName)?),
        ("col_state", msg(Msg::AdminColState)?),
        ("col_roles", msg(Msg::AdminColRoles)?),
        ("col_admin", msg(Msg::AdminColAdmin)?),
        ("col_passkeys", msg(Msg::AdminColPasskeys)?),
        ("col_last_sign_in", msg(Msg::AdminColLastSignIn)?),
        ("members", html(join(members))),
        ("invite_heading", msg(Msg::AdminInviteHeading)?),
        ("roles_label", msg(Msg::AdminInviteRolesLabel)?),
        ("roles", html(role_boxes(&view.active_roles, &[])?)),
        ("admin_label", msg(Msg::AdminInviteAdminLabel)?),
        ("hint_label", msg(Msg::AdminInviteHintLabel)?),
        ("hint_max", text(view.hint_max.to_string())),
        ("invite_url", text(format!("/r/{slug}/admin/invites"))),
        ("invite_button", msg(Msg::AdminInviteButton)?),
        ("invites_heading", msg(Msg::AdminInvitesHeading)?),
        ("invites", html(invites)),
        ("invites_none", html(invites_none)),
        ("activity_heading", msg(Msg::AdminActivityHeading)?),
        ("activity", html(activity)),
        ("activity_none", html(activity_none)),
        ("palette", html(palette(ctx)?)),
    ]);
    Ok(Body {
        name: Msg::PageNameAdmin.text()?.to_owned(),
        html: render_template(&ADMIN, &slots)?,
    })
}

pub(super) fn admin_member(view: &AdminMemberView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let slug = realm_slug(ctx, "the member page")?;
    let m = &view.member;
    let mut slots = script_root(&view.tokens, view.recent_until, view.script_msgs, ctx, slug)?;
    let retired: Vec<RoleName> = m
        .roles
        .iter()
        .filter(|r| !view.active_roles.contains(r))
        .cloned()
        .collect();
    let retired = if retired.is_empty() {
        empty()
    } else {
        let roles = roles_text(&retired)?;
        let t = Msg::AdminMemberRetiredRoles.fill(&[("roles", &roles)])?;
        render_template(&NOTE, &[("text", text(t))])?
    };
    let pending = match &view.pending_reinvite {
        Some(i) => {
            let t = Msg::AdminMemberPending.fill(&[("date", &format::date(i.expires_at)?)])?;
            render_template(&NOTE, &[("text", text(t))])?
        }
        None => empty(),
    };
    let disabled = m.state == UserState::Disabled;
    let (state_button, state_value) = if disabled {
        (Msg::AdminMemberEnable, "active")
    } else {
        (Msg::AdminMemberDisable, "disabled")
    };
    let (admin_button, admin_value) = if m.realm_admin {
        (Msg::AdminMemberRevokeAdmin, "false")
    } else {
        (Msg::AdminMemberGrantAdmin, "true")
    };
    let at = |path: &str| text(format!("/r/{slug}/admin/members/{path}"));
    let explain = Msg::AdminMemberReinviteExplain.fill(&[("member", &m.display_name)])?;
    slots.extend([
        ("is_self", text(view.is_self.to_string())),
        ("back_url", text(format!("/r/{slug}/admin"))),
        ("back", msg(Msg::AdminMemberBack)?),
        ("name", text(&m.display_name)),
        ("user", text(m.user_id.to_string())),
        ("col_state", msg(Msg::AdminColState)?),
        ("col_roles", msg(Msg::AdminColRoles)?),
        ("col_admin", msg(Msg::AdminColAdmin)?),
        ("col_passkeys", msg(Msg::AdminColPasskeys)?),
        ("col_last_sign_in", msg(Msg::AdminColLastSignIn)?),
        ("col_joined", msg(Msg::AdminColJoined)?),
        ("state", msg(state_msg(m.state))?),
        ("roles_text", text(roles_text(&m.roles)?)),
        ("admin", msg(yes_no(m.realm_admin))?),
        ("passkeys", text(passkeys(m)?)),
        ("last_sign_in", text(last_sign_in(m)?)),
        ("joined", text(format::date(m.created_at)?)),
        ("pending", html(pending)),
        ("roles_heading", msg(Msg::AdminMemberRolesHeading)?),
        ("roles", html(role_boxes(&view.active_roles, &m.roles)?)),
        ("retired", html(retired)),
        ("roles_save", msg(Msg::AdminMemberRolesSave)?),
        ("roles_url", at("roles")),
        ("admin_url", at("admin")),
        ("admin_value", text(admin_value)),
        ("admin_button", msg(admin_button)?),
        ("state_url", at("state")),
        ("state_value", text(state_value)),
        ("state_button", msg(state_button)?),
        ("signout_url", at("sign-out-everywhere")),
        ("signout", msg(Msg::AdminMemberSignout)?),
        ("reinvite_explain", text(explain)),
        ("reinvite_url", at("reinvite")),
        ("reinvite", msg(Msg::AdminMemberReinvite)?),
    ]);
    Ok(Body {
        name: Msg::PageNameAdminMember.text()?.to_owned(),
        html: render_template(&MEMBER, &slots)?,
    })
}

#[cfg(test)]
#[path = "admin_body_tests.rs"]
mod tests;

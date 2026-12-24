//! A page's body: its catalogue copy and brand text, in the shell for its kind.
use super::chrome::{brand_text, internal};
use super::ctx::PageCtx;
use super::msg::Msg;
use super::tpl::join;
use super::tpl::{render_template, template, Fragment, Slot, Template};
use super::{account, admin_body, gate};
use super::{CeremonyView, EndSessionView, EnrolmentView, Page};
use crate::ceremony::AUTHZ_CONTINUE;
use crate::oidc::authorize::params::Broken;
use axum::http::StatusCode;
use nbm_store::RealmConfig;
use nbm_types::{NbmError, TextSlots};
use std::collections::BTreeMap;

const MESSAGE: Template = template!("message");
const SIGN_IN: Template = template!("sign_in");
const SIGN_IN_CONFIRM: Template = template!("sign_in_confirm");
const INVITE: Template = template!("invite");
const ENROLMENT: Template = template!("enrolment");
const ENROLMENT_CLAIM: Template = template!("enrolment_claim");
const ENROLMENT_CONTINUE: Template = template!("enrolment_continue");
const SIGNED_OUT: Template = template!("signed_out");
const AUTHORIZE_BROKEN: Template = template!("authorize_broken");
const END_SESSION_CONFIRM: Template = template!("end_session_confirm");
const END_SESSION_HIDDEN: Template = template!("end_session_hidden");

pub(super) struct Body {
    /// The page's name, for the title.
    pub name: String,
    pub html: Fragment,
}

type Getter = fn(&TextSlots) -> Option<&String>;

fn text(s: String) -> Slot {
    Slot::Text(s)
}

pub(super) fn realm_config<'a>(ctx: &'a PageCtx, what: &str) -> Result<&'a RealmConfig, NbmError> {
    ctx.config()
        .ok_or_else(|| internal(format!("{what} needs a realm look")))
}

/// The English text of `m`, with `{realm}` filled in when it has one.
pub(super) fn fill_msg(m: Msg, ctx: &PageCtx) -> Result<String, NbmError> {
    match m.placeholders() {
        [] => m.text().map(str::to_owned),
        ["realm"] => {
            let cfg = realm_config(ctx, m.id())?;
            m.fill(&[("realm", cfg.realm.display_name.as_str())])
        }
        other => Err(internal(format!(
            "message `{}` takes {other:?}; a page can fill only `realm`",
            m.id()
        ))),
    }
}

/// A slot's text and language: the brand's when configured, else built-in English.
fn copy(
    ctx: &PageCtx,
    cfg: &RealmConfig,
    get: Getter,
    builtin: Msg,
) -> Result<(Slot, Slot), NbmError> {
    Ok(match brand_text(&cfg.realm.brand, get)? {
        Some((lang, t)) => (text(t.to_owned()), text(lang.to_owned())),
        None => (text(fill_msg(builtin, ctx)?), text("en".to_owned())),
    })
}

fn message(name: Msg, title: Msg, body: Msg, ctx: &PageCtx) -> Result<Body, NbmError> {
    let html = render_template(
        &MESSAGE,
        &[
            ("title", text(fill_msg(title, ctx)?)),
            ("text", text(fill_msg(body, ctx)?)),
        ],
    )?;
    Ok(Body {
        name: fill_msg(name, ctx)?,
        html,
    })
}

/// The messages the page script reads, as one JSON object (catalogue id to text) for the
/// form's `data-msgs` attribute; the template escapes it for the attribute.
pub(super) fn msgs_json(msgs: &[Msg], ctx: &PageCtx) -> Result<Slot, NbmError> {
    let mut map = BTreeMap::new();
    for m in msgs {
        map.insert(m.id(), fill_msg(*m, ctx)?);
    }
    serde_json::to_string(&map)
        .map(Slot::Text)
        .map_err(|e| internal(format!("page messages do not serialise: {e}")))
}

struct Ceremony {
    template: Template,
    name: Msg,
    /// The page's path under `/r/{slug}/`; its endpoints are `<path>/start` and `<path>/finish`.
    path: &'static str,
    heading: (Getter, Msg),
    intro: (Getter, Msg),
    field_label: Msg,
    button: Msg,
    /// Whether the page carries the authorization it continues, as `data-txn` (empty for none).
    txn: bool,
}

/// A ceremony page; `extra` are the slots its template has beyond the shared ones.
fn ceremony(
    c: &Ceremony,
    view: &CeremonyView,
    ctx: &PageCtx,
    extra: Vec<(&'static str, Slot)>,
) -> Result<Body, NbmError> {
    let cfg = realm_config(ctx, c.template.name)?;
    let (heading, heading_lang) = copy(ctx, cfg, c.heading.0, c.heading.1)?;
    let (intro, intro_lang) = copy(ctx, cfg, c.intro.0, c.intro.1)?;
    let endpoint = |step: &str| text(format!("/r/{}/{}/{step}", cfg.realm.slug, c.path));
    let mut slots = vec![
        ("heading", heading),
        ("heading_lang", heading_lang),
        ("intro", intro),
        ("intro_lang", intro_lang),
        ("msgs", msgs_json(view.script_msgs, ctx)?),
        ("start_url", endpoint("start")),
        ("finish_url", endpoint("finish")),
        ("start_token", text(view.start_token.clone())),
        ("finish_token", text(view.finish_token.clone())),
        ("field_label", text(fill_msg(c.field_label, ctx)?)),
        ("button", text(fill_msg(c.button, ctx)?)),
    ];
    if c.txn {
        slots.push(("txn", text(view.txn.clone().unwrap_or_default())));
    }
    slots.extend(extra);
    Ok(Body {
        name: fill_msg(c.name, ctx)?,
        html: render_template(&c.template, &slots)?,
    })
}

/// Confirm mode: the recent-authentication ceremony, bound to the session, for the
/// signed-in member `name` (request-derived, so a filled message in a text slot); on success
/// the script continues the pending authorization.
fn confirm(view: &CeremonyView, name: &str, ctx: &PageCtx) -> Result<Body, NbmError> {
    let slug = &realm_config(ctx, SIGN_IN_CONFIRM.name)?.realm.slug;
    let url = |path: &str| text(format!("/r/{slug}/{path}"));
    // Continue answers a transaction other than the page's own with the replaced notice.
    let txn = view
        .txn
        .as_deref()
        .ok_or_else(|| internal("a confirm page needs its transaction".into()))?;
    let next = url(&format!("{AUTHZ_CONTINUE}?txn={txn}"));
    let html = render_template(
        &SIGN_IN_CONFIRM,
        &[
            (
                "heading",
                text(Msg::SignInConfirmHeading.fill(&[("name", name)])?),
            ),
            ("intro", text(fill_msg(Msg::SignInConfirmIntro, ctx)?)),
            ("msgs", msgs_json(view.script_msgs, ctx)?),
            ("start_url", url("account/reauth/start")),
            ("finish_url", url("account/reauth/finish")),
            ("start_token", text(view.start_token.clone())),
            ("finish_token", text(view.finish_token.clone())),
            ("next_url", next),
            ("button", text(fill_msg(Msg::SignInConfirmButton, ctx)?)),
        ],
    )?;
    Ok(Body {
        name: fill_msg(Msg::PageNameSignIn, ctx)?,
        html,
    })
}

/// The enrolment page: the invite page's ceremony and branded copy, for a new member of an
/// app's enrolment, with the name hint pre-filled and a way back to the app; then a sign-in
/// for a member who already has a passkey or, with a live session, "Continue as" that member
/// and the ceremony as "Create a new passkey instead". The hint, the app's label and the
/// member's name are request-derived, so each enters as text (inside a filled message).
fn enrolment(view: &EnrolmentView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let slug = &realm_config(ctx, ENROLMENT.name)?.realm.slug;
    let url = |path: &str| text(format!("/r/{slug}/enrolment/{path}"));
    let (choice, button) = match &view.member {
        None => {
            let html = render_template(
                &ENROLMENT_CLAIM,
                &[
                    ("start_url", url("claim/start")),
                    ("finish_url", url("claim/finish")),
                    ("claim", text(fill_msg(Msg::EnrolmentClaim, ctx)?)),
                ],
            )?;
            (html, Msg::InviteButton)
        }
        Some(m) => {
            let name = [("name", m.name.as_str())];
            let html = render_template(
                &ENROLMENT_CONTINUE,
                &[
                    ("signed_in", text(Msg::EnrolmentSignedIn.fill(&name)?)),
                    ("continue_url", url("continue")),
                    ("token", text(m.token.clone())),
                    ("continue", text(Msg::EnrolmentContinue.fill(&name)?)),
                ],
            )?;
            (html, Msg::EnrolmentCreateInstead)
        }
    };
    let extra = vec![
        ("name", text(view.name.clone())),
        ("choice", Slot::Html(choice)),
        ("cancel_url", url("cancel")),
        (
            "cancel",
            text(Msg::EnrolmentCancel.fill(&[("app", &view.app)])?),
        ),
    ];
    let c = Ceremony {
        template: ENROLMENT,
        name: Msg::PageNameEnrolment,
        path: "enrolment",
        heading: (|s| s.invite_heading.as_ref(), Msg::InviteHeading),
        intro: (|s| s.invite_intro.as_ref(), Msg::InviteIntro),
        field_label: Msg::InviteNameLabel,
        button,
        txn: true,
    };
    ceremony(&c, &view.ceremony, ctx, extra)
}

/// The broken-link page. The client's label is the only request-derived text, and it enters
/// the page as a filled catalogue message in a text slot.
fn authorize_broken(broken: &Broken, ctx: &PageCtx) -> Result<Body, NbmError> {
    let (title, body) = match broken {
        Broken::UnknownClient => (
            Msg::AuthorizeBrokenClientTitle,
            fill_msg(Msg::AuthorizeBrokenClientText, ctx)?,
        ),
        Broken::BadRedirect { app } => (
            Msg::AuthorizeBrokenRedirectTitle,
            Msg::AuthorizeBrokenRedirectText.fill(&[("app", app)])?,
        ),
    };
    let name = fill_msg(title, ctx)?;
    Ok(Body {
        html: render_template(
            &AUTHORIZE_BROKEN,
            &[("title", text(name.clone())), ("text", text(body))],
        )?,
        name,
    })
}

/// A hidden field of the end-session form; request-derived values enter as text.
fn hidden(name: &str, value: &str) -> Result<Fragment, NbmError> {
    render_template(
        &END_SESSION_HIDDEN,
        &[
            ("name", text(name.to_owned())),
            ("value", text(value.to_owned())),
        ],
    )
}

/// The end-session confirmation: a plain form, no script. The form carries back what the
/// redirect rule needs (the client, the kept post-logout URI and `state`).
fn end_session_confirm(view: &EndSessionView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let slug = &realm_config(ctx, END_SESSION_CONFIRM.name)?.realm.slug;
    let mut fields = Vec::new();
    if let Some(c) = &view.client_id {
        fields.push(hidden("client_id", &c.to_string())?);
    }
    if let Some(u) = &view.post_logout {
        fields.push(hidden("post_logout_redirect_uri", u.as_str())?);
    }
    if let Some(s) = &view.state {
        fields.push(hidden("state", s)?);
    }
    let name = fill_msg(Msg::EndSessionConfirmTitle, ctx)?;
    let html = render_template(
        &END_SESSION_CONFIRM,
        &[
            ("title", text(name.clone())),
            ("text", text(fill_msg(Msg::EndSessionConfirmText, ctx)?)),
            ("action", text(format!("/r/{slug}/end-session"))),
            ("form_token", text(view.form_token.clone())),
            ("hidden", Slot::Html(join(fields))),
            ("button", text(fill_msg(Msg::EndSessionConfirmButton, ctx)?)),
        ],
    )?;
    Ok(Body { name, html })
}

fn error_copy(status: StatusCode) -> (Msg, Msg) {
    match status {
        StatusCode::NOT_FOUND => (Msg::ErrorNotFoundTitle, Msg::ErrorNotFoundText),
        StatusCode::SERVICE_UNAVAILABLE => (Msg::ErrorUnavailableTitle, Msg::ErrorUnavailableText),
        s if s.is_client_error() => (Msg::ErrorRefusedTitle, Msg::ErrorRefusedText),
        _ => (Msg::ErrorInternalTitle, Msg::ErrorInternalText),
    }
}

pub(super) fn build(page: &Page, ctx: &PageCtx) -> Result<Body, NbmError> {
    match page {
        Page::Error(status) => {
            let (title, body) = error_copy(*status);
            message(Msg::PageNameError, title, body, ctx)
        }
        Page::Busy => message(Msg::PageNameBusy, Msg::BusyTitle, Msg::BusyText, ctx),
        Page::Maintenance => message(
            Msg::PageNameMaintenance,
            Msg::MaintenanceTitle,
            Msg::MaintenanceText,
            ctx,
        ),
        Page::Throttled { .. } => message(
            Msg::PageNameThrottled,
            Msg::ThrottledTitle,
            Msg::ThrottledText,
            ctx,
        ),
        Page::Notice { title, text, .. } => message(*title, *title, *text, ctx),
        Page::SignIn(
            view @ CeremonyView {
                confirm: Some(name),
                ..
            },
        ) => confirm(view, name, ctx),
        Page::SignIn(view) => ceremony(
            &Ceremony {
                template: SIGN_IN,
                name: Msg::PageNameSignIn,
                path: "sign-in",
                heading: (|s| s.sign_in_heading.as_ref(), Msg::SignInHeading),
                intro: (|s| s.sign_in_intro.as_ref(), Msg::SignInIntro),
                field_label: Msg::LabelSignInField,
                button: Msg::SignInButton,
                txn: true,
            },
            view,
            ctx,
            vec![],
        ),
        Page::Invite(view) => ceremony(
            &Ceremony {
                template: INVITE,
                name: Msg::PageNameInvite,
                path: "invite",
                heading: (|s| s.invite_heading.as_ref(), Msg::InviteHeading),
                intro: (|s| s.invite_intro.as_ref(), Msg::InviteIntro),
                field_label: Msg::InviteNameLabel,
                button: Msg::InviteButton,
                txn: false,
            },
            view,
            ctx,
            vec![],
        ),
        Page::Enrolment(view) => enrolment(view, ctx),
        Page::AuthorizeBroken(broken) => authorize_broken(broken, ctx),
        Page::EndSessionConfirm(view) => end_session_confirm(view, ctx),
        Page::GateForbidden(view) => gate::forbidden(view, ctx),
        Page::GateSignoutConfirm(view) => gate::signout_confirm(view, ctx),
        Page::GateLink {
            title, text, link, ..
        } => gate::link(*title, *text, *link, ctx),
        Page::Account(view) => account::build(view, ctx),
        Page::Admin(view) => admin_body::admin(view, ctx),
        Page::AdminMember(view) => admin_body::admin_member(view, ctx),
        Page::SignedOut => {
            let cfg = realm_config(ctx, "signed_out")?;
            let (message, lang) = copy(
                ctx,
                cfg,
                |s| s.signed_out_message.as_ref(),
                Msg::SignedOutMessage,
            )?;
            Ok(Body {
                name: fill_msg(Msg::PageNameSignedOut, ctx)?,
                html: render_template(&SIGNED_OUT, &[("message", message), ("lang", lang)])?,
            })
        }
    }
}

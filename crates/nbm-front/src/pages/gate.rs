//! The gate's own pages beyond its notices: the missing-roles page (contract §5.1 row 8) and
//! the page with a link back to the protected site (the callback's failure, contract §5.3).
use super::body::{fill_msg, realm_config, Body};
use super::ctx::PageCtx;
use super::msg::Msg;
use super::tpl::{render_template, template, Slot, Template};
use nbm_types::{NbmError, RoleName};

const GATE_FORBIDDEN: Template = template!("gate_forbidden");
const GATE_LINK: Template = template!("gate_link");
const GATE_SIGNOUT_CONFIRM: Template = template!("gate_signout_confirm");

/// Row 8: the roles the route needs that the member doesn't hold, and where to manage access.
#[derive(Debug, Clone)]
pub struct GateForbiddenView {
    /// In the route's order.
    pub missing: Vec<RoleName>,
    /// `https://<auth_host>/r/<slug>/account`.
    pub account_url: String,
}

pub(super) fn forbidden(view: &GateForbiddenView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let cfg = realm_config(ctx, GATE_FORBIDDEN.name)?;
    let roles: Vec<&str> = view.missing.iter().map(RoleName::as_str).collect();
    let text = Msg::GateForbiddenText.fill(&[
        ("realm", cfg.realm.display_name.as_str()),
        ("roles", &roles.join(", ")),
    ])?;
    let name = fill_msg(Msg::GateForbiddenTitle, ctx)?;
    let html = render_template(
        &GATE_FORBIDDEN,
        &[
            ("title", Slot::Text(name.clone())),
            ("text", Slot::Text(text)),
            ("ask", Slot::Text(fill_msg(Msg::GateForbiddenAsk, ctx)?)),
            ("account_url", Slot::Text(view.account_url.clone())),
            (
                "account",
                Slot::Text(fill_msg(Msg::GateForbiddenAccount, ctx)?),
            ),
        ],
    )?;
    Ok(Body { name, html })
}

/// The sign-out confirmation: a plain form, no script, carrying the form token.
#[derive(Debug, Clone)]
pub struct GateSignoutView {
    pub form_token: String,
}

pub(super) fn signout_confirm(view: &GateSignoutView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let name = fill_msg(Msg::GateSignoutConfirmTitle, ctx)?;
    let html = render_template(
        &GATE_SIGNOUT_CONFIRM,
        &[
            ("title", Slot::Text(name.clone())),
            (
                "text",
                Slot::Text(fill_msg(Msg::GateSignoutConfirmText, ctx)?),
            ),
            ("action", Slot::Text(crate::gate::signout::PATH.to_owned())),
            ("form_token", Slot::Text(view.form_token.clone())),
            (
                "button",
                Slot::Text(fill_msg(Msg::GateSignoutConfirmButton, ctx)?),
            ),
        ],
    )?;
    Ok(Body { name, html })
}

/// A title, a sentence and a link to the protected site's `/`.
pub(super) fn link(title: Msg, text: Msg, link: Msg, ctx: &PageCtx) -> Result<Body, NbmError> {
    let name = fill_msg(title, ctx)?;
    let html = render_template(
        &GATE_LINK,
        &[
            ("title", Slot::Text(name.clone())),
            ("text", Slot::Text(fill_msg(text, ctx)?)),
            ("link", Slot::Text(fill_msg(link, ctx)?)),
        ],
    )?;
    Ok(Body { name, html })
}

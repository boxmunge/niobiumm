//! The account page: a member's passkeys with rename and remove, add a passkey, sign out, and
//! the way back to the app. Its forms carry their endpoints, tokens and copy for the ceremony
//! script.
use super::body::{msgs_json, Body};
use super::chrome::internal;
use super::format;
use super::msg::Msg;
use super::tpl::{render_template, template, Fragment, Slot, Template};
use super::PageCtx;
use nbm_types::NbmError;

const ACCOUNT: Template = template!("account");
const PASSKEY_ITEM: Template = template!("passkey_item");
const NOTE: Template = template!("account_note");
const APP: Template = template!("account_app");

/// The form tokens the page embeds, each for its own purpose.
#[derive(Debug, Clone)]
pub struct AccountTokens {
    pub account: String,
    pub add_start: String,
    pub add_finish: String,
    pub reauth_start: String,
    pub reauth_finish: String,
}

#[derive(Debug, Clone)]
pub struct PasskeyView {
    pub row: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub flagged: bool,
}

/// Where "Go to <app>" leads.
#[derive(Debug, Clone)]
pub struct AppLink {
    pub label: String,
    pub url: String,
}

#[derive(Debug, Clone)]
pub struct AccountView {
    pub tokens: AccountTokens,
    pub passkeys: Vec<PasskeyView>,
    pub app: Option<AppLink>,
    /// The longest passkey name the page accepts.
    pub name_max: usize,
    /// Whether the member is an active realm admin, who gets a link to the admin page.
    pub realm_admin: bool,
    /// Until when (unix seconds) the session's last authentication counts as recent.
    pub recent_until: i64,
    pub script: Option<&'static str>,
    /// The messages the script reads, as each form's `data-msgs` JSON attribute.
    pub script_msgs: &'static [Msg],
}

fn text(s: String) -> Slot {
    Slot::Text(s)
}

fn msg(m: Msg) -> Result<Slot, NbmError> {
    m.text().map(|t| text(t.to_owned()))
}

fn passkey_item(p: &PasskeyView, view: &AccountView) -> Result<Fragment, NbmError> {
    let used = match p.last_used_at {
        None => Msg::PasskeyNeverUsed.text()?.to_owned(),
        Some(at) => Msg::PasskeyLastUsed.fill(&[("date", &format::date(at)?)])?,
    };
    let added = Msg::PasskeyAdded.fill(&[("date", &format::date(p.created_at)?)])?;
    let sep = msg(Msg::PasskeyMetaSeparator)?;
    let flag = if p.flagged {
        render_template(&NOTE, &[("text", msg(Msg::PasskeyFlagged)?)])?
    } else {
        Fragment::trusted(String::new())
    };
    render_template(
        &PASSKEY_ITEM,
        &[
            ("row", text(p.row.to_string())),
            ("name", text(p.name.clone())),
            ("name_max", text(view.name_max.to_string())),
            ("name_label", msg(Msg::LabelPasskeyName)?),
            ("rename", msg(Msg::ButtonRename)?),
            ("remove", msg(Msg::ButtonRemove)?),
            ("added", text(added)),
            ("sep", sep),
            ("used", text(used)),
            ("flag", Slot::Html(flag)),
        ],
    )
}

pub(super) fn build(view: &AccountView, ctx: &PageCtx) -> Result<Body, NbmError> {
    let cfg = ctx
        .config()
        .ok_or_else(|| internal("the account page needs a realm look".into()))?;
    let slug = cfg.realm.slug.as_str();
    let items: String = view
        .passkeys
        .iter()
        .map(|p| passkey_item(p, view).map(Fragment::into_string))
        .collect::<Result<_, _>>()?;
    let note = match &view.app {
        Some(app) => render_template(
            &APP,
            &[
                ("url", text(app.url.clone())),
                (
                    "label",
                    text(Msg::AccountGoToApp.fill(&[("app", &app.label)])?),
                ),
            ],
        )?,
        None => render_template(&NOTE, &[("text", msg(Msg::AccountSetUp)?)])?,
    };
    let admin = if view.realm_admin {
        let label = Msg::AccountAdminLink.fill(&[("realm", cfg.realm.display_name.as_str())])?;
        render_template(
            &APP,
            &[
                ("url", text(format!("/r/{slug}/admin"))),
                ("label", text(label)),
            ],
        )?
    } else {
        Fragment::trusted(String::new())
    };
    let url = |path: &str| text(format!("/r/{slug}/account/{path}"));
    let t = &view.tokens;
    let html = render_template(
        &ACCOUNT,
        &[
            ("title", msg(Msg::TitleAccount)?),
            ("msgs", msgs_json(view.script_msgs, ctx)?),
            ("account_token", text(t.account.clone())),
            ("recent_until", text(view.recent_until.to_string())),
            ("rename_url", url("passkeys/rename")),
            ("remove_url", url("passkeys/remove")),
            ("sign_out_url", url("sign-out")),
            ("sign_out_everywhere_url", url("sign-out-everywhere")),
            ("reauth_start_url", url("reauth/start")),
            ("reauth_finish_url", url("reauth/finish")),
            ("reauth_start_token", text(t.reauth_start.clone())),
            ("reauth_finish_token", text(t.reauth_finish.clone())),
            ("items", Slot::Html(Fragment::trusted(items))),
            ("sign_out", msg(Msg::ButtonSignOut)?),
            ("sign_out_everywhere", msg(Msg::ButtonSignOutEverywhere)?),
            ("add_start_url", url("passkeys/add/start")),
            ("add_finish_url", url("passkeys/add/finish")),
            ("add_start_token", text(t.add_start.clone())),
            ("add_finish_token", text(t.add_finish.clone())),
            ("add", msg(Msg::ButtonAddPasskey)?),
            ("note", Slot::Html(note)),
            ("admin", Slot::Html(admin)),
        ],
    )?;
    Ok(Body {
        name: Msg::TitleAccount.text()?.to_owned(),
        html,
    })
}

#[cfg(test)]
#[path = "account_tests.rs"]
mod tests;

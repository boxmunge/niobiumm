//! Server-rendered pages: the message catalogue, the template layer and the pages built on them.
//!
//! Catalogue and formatting output is plain text, never HTML. Escaping happens exactly once,
//! in `tpl`, at the point of insertion into a page.
mod account;
pub mod activity;
mod admin_body;
mod body;
mod chrome;
pub mod css;
mod ctx;
pub mod format;
mod gate;
pub mod msg;
pub mod rejections;
pub mod tpl;

use crate::log::{Level, Line, Logger};
use crate::mw::headers::{CspExtra, CspNonce, Origin};
use crate::oidc::authorize::params::Broken;
pub use crate::oidc::end_session::page::EndSessionView;
pub use account::{AccountTokens, AccountView, AppLink, PasskeyView};
pub use activity::ActivityLine;
pub use admin_body::{AdminMemberView, AdminPaging, AdminTokens, AdminView};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrome::{has_images, internal};
pub use ctx::{Look, PageCtx};
pub use gate::{GateForbiddenView, GateSignoutView};
use msg::Msg;
use nbm_types::NbmError;
use tpl::{render_template, template, Fragment, Slot, Template};

const LAYOUT: Template = template!("layout");
const SCRIPT: Template = template!("script");

/// How many times the busy page reloads itself in half a minute.
pub const BUSY_RELOADS: usize = 3;

/// The busy page's script: one reload after a second, unless this tab already reloaded a busy
/// page [`BUSY_RELOADS`] times in the last 30 seconds (or can't keep count), so a box that
/// stays busy is not asked again every second for ever.
const BUSY_SCRIPT: &str = r#"(() => {
  const key = "busy-reloads", now = Date.now();
  let seen;
  try {
    seen = JSON.parse(sessionStorage.getItem(key) || "[]").filter((t) => now - t < 30000);
    if (seen.length >= 3) return;
    seen.push(now);
    sessionStorage.setItem(key, JSON.stringify(seen));
  } catch (e) {
    return;
  }
  setTimeout(() => location.reload(), 1000);
})();"#;

/// What a sign-in or invitation page carries beyond the realm's look.
#[derive(Debug, Clone)]
pub struct CeremonyView {
    /// The tokens for the page's start and finish endpoints.
    pub start_token: String,
    pub finish_token: String,
    /// The pending authorization a sign-in belongs to, when it has one.
    pub txn: Option<String>,
    /// The page script, from this crate's own source; at most one per page.
    pub script: Option<&'static str>,
    /// The messages the script reads, as the form's `data-msgs` JSON attribute.
    pub script_msgs: &'static [Msg],
    /// Confirm mode: the signed-in member's display name. The page then runs the recent
    /// authentication, bound to the session, and continues the pending authorization.
    pub confirm: Option<String>,
}

/// The enrolment page (contract §4.3): the registration ceremony of an app enrolment.
#[derive(Debug, Clone)]
pub struct EnrolmentView {
    pub ceremony: CeremonyView,
    /// The enrolment's name hint, pre-filled (empty for none).
    pub name: String,
    /// The app's label, for the way back to it.
    pub app: String,
    /// With a live session: the member to continue as, instead of signing in.
    pub member: Option<ContinueAs>,
}

/// The signed-in member an enrolment page offers to continue as.
#[derive(Debug, Clone)]
pub struct ContinueAs {
    /// Their display name (request-derived text).
    pub name: String,
    /// The "Continue as" form token, bound to the session cookie.
    pub token: String,
}

#[derive(Debug, Clone)]
pub enum Page {
    Error(StatusCode),
    /// `503` with `Retry-After: 1` for a page load that found no place: it reloads itself
    /// after a second, at most [`BUSY_RELOADS`] times in half a minute.
    Busy,
    Maintenance,
    Throttled {
        retry_after: u64,
    },
    /// A page for a refusal or a state: `marker` becomes `data-page` (`^[a-z][a-z-]*$`);
    /// the messages may use only `{realm}`. The title doubles as the page name in `<title>`.
    Notice {
        status: StatusCode,
        marker: &'static str,
        title: Msg,
        text: Msg,
    },
    SignIn(CeremonyView),
    Invite(CeremonyView),
    Enrolment(EnrolmentView),
    Account(AccountView),
    Admin(AdminView),
    AdminMember(AdminMemberView),
    SignedOut,
    /// The end-session confirmation (contract §4.8).
    EndSessionConfirm(EndSessionView),
    /// An authorize request that cannot be answered by redirect (contract §4.3).
    AuthorizeBroken(Broken),
    /// The gate's missing-roles page (contract §5.1 row 8).
    GateForbidden(GateForbiddenView),
    /// The gate's sign-out confirmation (contract §5).
    GateSignoutConfirm(GateSignoutView),
    /// A gate page with one link back to the protected site's `/` (the callback's failure).
    /// The messages take no placeholders.
    GateLink {
        status: StatusCode,
        marker: &'static str,
        title: Msg,
        text: Msg,
        link: Msg,
    },
}

impl Page {
    fn status(&self) -> StatusCode {
        match self {
            Self::Error(s) | Self::Notice { status: s, .. } | Self::GateLink { status: s, .. } => {
                *s
            }
            Self::Maintenance | Self::Busy => StatusCode::SERVICE_UNAVAILABLE,
            Self::AuthorizeBroken(_) => StatusCode::BAD_REQUEST,
            Self::GateForbidden(_) => StatusCode::FORBIDDEN,
            Self::Throttled { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::SignIn(_)
            | Self::Invite(_)
            | Self::Enrolment(_)
            | Self::Account(_)
            | Self::Admin(_)
            | Self::AdminMember(_)
            | Self::EndSessionConfirm(_)
            | Self::GateSignoutConfirm(_)
            | Self::SignedOut => StatusCode::OK,
        }
    }

    fn marker(&self) -> &'static str {
        match self {
            Self::Error(_) => "error",
            Self::Maintenance => "maintenance",
            Self::Busy => "busy",
            Self::Throttled { .. } => "throttled",
            Self::Notice { marker, .. } | Self::GateLink { marker, .. } => marker,
            Self::SignIn(_) => "sign-in",
            Self::Invite(_) => "invite",
            Self::Enrolment(_) => "enrolment",
            Self::Account(_) => "account",
            Self::Admin(_) => "admin",
            Self::AdminMember(_) => "admin-member",
            Self::SignedOut => "signed-out",
            Self::EndSessionConfirm(_) => "end-session-confirm",
            Self::AuthorizeBroken(_) => "authorize-broken",
            Self::GateForbidden(_) => "gate-forbidden",
            Self::GateSignoutConfirm(_) => "gate-signout-confirm",
        }
    }

    fn script(&self) -> Option<&'static str> {
        match self {
            Self::SignIn(v) | Self::Invite(v) => v.script,
            Self::Enrolment(v) => v.ceremony.script,
            Self::Account(v) => v.script,
            Self::Admin(v) => Some(v.script),
            Self::AdminMember(v) => Some(v.script),
            Self::Busy => Some(BUSY_SCRIPT),
            _ => None,
        }
    }
}

fn valid_marker(m: &str) -> bool {
    let mut chars = m.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c == '-')
}

fn script_fragment(code: &'static str, ctx: &PageCtx) -> Result<Fragment, NbmError> {
    let lower = code.to_ascii_lowercase();
    if lower.contains("</") || lower.contains("<!--") {
        return Err(internal("the page script contains `</` or `<!--`".into()));
    }
    render_template(
        &SCRIPT,
        &[
            ("nonce", Slot::Text(ctx.nonce.0.clone())),
            ("code", Slot::Html(Fragment::trusted(code.to_owned()))),
        ],
    )
}

fn csp_extra(ctx: &PageCtx) -> Result<CspExtra, NbmError> {
    let img_src = match &ctx.look {
        Look::Realm {
            config,
            absolute_images: true,
        } if has_images(&config.realm.brand) => Some(
            Origin::parse(&format!("https://{}", config.realm.auth_host))
                .map_err(|e| internal(e.message))?,
        ),
        _ => None,
    };
    Ok(CspExtra {
        form_action: ctx.form_action.clone(),
        img_src,
    })
}

/// Renders `page` in `ctx`'s look.
///
/// # Errors
/// `internal` when the page cannot be built: a bad marker, a script holding `</`, a message
/// with a placeholder other than `{realm}`, or a realm-only page under the built-in look.
pub fn render(page: &Page, ctx: &PageCtx) -> Result<Response, NbmError> {
    if !valid_marker(page.marker()) {
        return Err(internal(format!(
            "page marker `{}` does not match ^[a-z][a-z-]*$",
            page.marker()
        )));
    }
    if let Page::Error(s) = page {
        if s.as_u16() < 400 {
            return Err(internal(format!(
                "an error page needs a status of 400 or more, not {s}"
            )));
        }
    }
    let body = body::build(page, ctx)?;
    let chrome = chrome::chrome(ctx, &body.name)?;
    let script = match page.script() {
        Some(code) => script_fragment(code, ctx)?,
        None => Fragment::trusted(String::new()),
    };
    let html = render_template(
        &LAYOUT,
        &[
            ("title", Slot::Text(chrome.title)),
            ("favicon", Slot::Html(chrome.favicon)),
            ("nonce", Slot::Text(ctx.nonce.0.clone())),
            ("css", Slot::Html(chrome.css)),
            ("mark", Slot::Html(chrome.mark)),
            ("marker", Slot::Text(page.marker().to_owned())),
            ("body", Slot::Html(body.html)),
            ("script", Slot::Html(script)),
        ],
    )?;
    let mut resp = (page.status(), html.into_string()).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Page::Throttled { retry_after } = page {
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(*retry_after));
    }
    if let Page::Busy = page {
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    }
    resp.extensions_mut().insert(csp_extra(ctx)?);
    Ok(resp)
}

/// A fixed English `500`, built with no templating so it cannot fail. Invariant: the nonce is
/// base64url (no quote, angle bracket or ampersand) and every other value is a constant, so
/// nothing needs escaping.
#[must_use]
pub fn static_500(nonce: &CspNonce) -> Response {
    debug_assert!(
        nonce
            .0
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "the CSP nonce is not base64url"
    );
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Something went wrong</title><style nonce=\"{n}\">body{{font-family:system-ui,sans-serif;\
margin:3rem auto;max-width:34rem;padding:0 1rem;line-height:1.5}}h1{{font-size:1.4rem}}</style>\
</head><body><main data-page=\"error\"><h1>Something went wrong</h1><p>The sign-in service hit \
an internal error. Please try again later.</p></main></body></html>",
        n = nonce.0
    );
    let mut resp = (StatusCode::INTERNAL_SERVER_ERROR, body).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

/// [`render`], but a failure is logged (once a minute per page) and answered with
/// [`static_500`].
#[must_use]
pub fn respond(page: &Page, ctx: &PageCtx, logger: &Logger) -> Response {
    render(page, ctx).unwrap_or_else(|e| {
        let marker = page.marker();
        logger.emit_coalesced(
            &format!("page_render_failed {marker}"),
            Line::new(
                Level::Error,
                "page_render_failed",
                format!("page `{marker}` failed to render: {}", e.message),
            ),
        );
        static_500(&ctx.nonce)
    })
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;

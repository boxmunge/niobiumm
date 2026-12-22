//! The end-session confirmation page: the form token bound to the browser's own cookie, and
//! the post-logout URI only when it is kept.
use crate::cookies as jar;
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::mw::headers::{Origin, SameOriginReferrer};
use crate::oidc::authorize::unavailable;
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::cookie;
use axum::http::header::SET_COOKIE;
use axum::http::HeaderMap;
use axum::response::Response;
use nbm_types::{ClientId, ErrorCode, NbmError, RedirectUri};

use super::ROUTE;

/// What the confirmation page carries back with its form.
#[derive(Debug, Clone)]
pub struct EndSessionView {
    pub form_token: String,
    /// The post-logout URI, only when it is registered for the client.
    pub post_logout: Option<RedirectUri>,
    pub state: Option<String>,
    pub client_id: Option<ClientId>,
}

/// The cookie a form token binds to: the realm session cookie when the browser sends a
/// well-formed one, else the pre cookie. Issuing and verifying use this one rule.
pub(super) fn bound_name(realm: &RealmCtx, headers: &HeaderMap) -> String {
    let name = cookie::session_name(&realm.slug);
    if jar::cookie(headers, &name).is_some_and(cookie::well_formed) {
        name
    } else {
        cookie::PRE.to_owned()
    }
}

/// The origin a form may post to so the browser follows the redirect to `uri` (CSP
/// `form-action` covers redirects). Registered URIs are `https://host/...` with no port.
fn origin_of(uri: &RedirectUri) -> Result<Origin, NbmError> {
    let rest = uri.as_str().strip_prefix("https://");
    let host = rest.and_then(|r| r.split('/').next()).unwrap_or_default();
    Origin::parse(&format!("https://{host}"))
}

fn internal(message: String) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, "report this as a bug")
}

/// The confirmation page. A browser with no session cookie gets its pre cookie (reused or
/// minted) so the token has something to bind to; nothing is stored.
pub(super) fn confirm(
    state: &AppState,
    realm: &RealmCtx,
    ctx: PageCtx,
    headers: &HeaderMap,
    view: (Option<RedirectUri>, Option<String>, Option<ClientId>),
) -> Response {
    let (post_logout, echo, client_id) = view;
    let session = jar::cookie(headers, &cookie::session_name(&realm.slug))
        .filter(|v| cookie::well_formed(v))
        .map(str::to_owned);
    let (bound, pre) = match session {
        Some(v) => (v, None),
        None => match cookie::pre_value(headers).map(str::to_owned) {
            Some(p) => (p.clone(), Some(p)),
            None => match cookie::new_secret() {
                Ok(p) => (p.clone(), Some(p)),
                Err(e) => return unavailable(realm, &ctx, ROUTE, &e),
            },
        },
    };
    let issued = BoundCookie::new(&bound).map(|b| {
        let (purpose, now) = (FormPurpose::EndSession, realm.clock.now());
        FormToken::issue(state.mac(), purpose, &realm.realm_id, b, now)
    });
    let form_token = match issued {
        Ok(t) => t,
        Err(e) => return unavailable(realm, &ctx, ROUTE, &e),
    };
    let ctx = match post_logout.as_ref().map(origin_of) {
        None => ctx,
        Some(Ok(o)) => ctx.with_form_action(o),
        Some(Err(e)) => {
            let e = internal(format!(
                "a registered post-logout URI has no origin: {}",
                e.message
            ));
            return unavailable(realm, &ctx, ROUTE, &e);
        }
    };
    let page = Page::EndSessionConfirm(EndSessionView {
        form_token,
        post_logout,
        state: echo,
        client_id,
    });
    let mut resp = respond(&page, &ctx, &realm.logger);
    // The form's POST is checked against `Origin`, which a `no-referrer` page sends as null.
    resp.extensions_mut().insert(SameOriginReferrer);
    if let Some(p) = pre {
        resp.headers_mut().append(SET_COOKIE, cookie::set_pre(&p));
    }
    resp
}

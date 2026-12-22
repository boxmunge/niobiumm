//! `GET|POST /r/<realm>/end-session` (RP-initiated logout; contract §4.8).
//!
//! A valid `id_token_hint` (expiry is not enforced) ends the session only when the browser
//! also presents the realm session cookie of the session the hint names: a leaked ID token
//! cannot sign anyone else out. Every other request gets the confirmation page, and signing
//! out then needs the form `POST` from that page (`Origin` and a form token). A hint from
//! another issuer, a `client_id` that is not the hint's `aud`, and a repeated or oversized
//! parameter are the broken-link page: nothing ends and nothing redirects. A signature or
//! `typ` failure is just "no valid hint". `post_logout_redirect_uri` is honoured only as an
//! exact registered URI of the client; otherwise the signed-out page answers, so the
//! redirect never carries request data except `state`. GET writes nothing.
pub mod page;

use crate::audit_origin::Origin;
use crate::cookies::{self, FormPurpose};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::oidc::authorize::unavailable;
use crate::oidc::bearer::{self, Invalid};
use crate::pages::msg::Msg;
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::{self, cookie, SessionCtx};
use crate::stage::staged_write_with;
use axum::extract::{Path, Request, State};
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use nbm_store::{ClientKind, RealmConfig};
use nbm_types::{ClientId, RedirectUri};

/// The route template, for log lines.
pub const ROUTE: &str = "/r/{realm}/end-session";

/// The longest `post_logout_redirect_uri` or `client_id`, in decoded bytes.
const MAX_PARAM: usize = 2_048;
/// The longest `state`.
const MAX_STATE: usize = 512;
/// The most a form body is read for (the global body cap).
const MAX_BODY: usize = 65_536;

const BROKEN: Page = Page::Notice {
    status: StatusCode::BAD_REQUEST,
    marker: "end-session-broken",
    title: Msg::EndSessionBrokenTitle,
    text: Msg::EndSessionBrokenText,
};

/// A request the page for a broken link answers: a repeated, oversized or malformed
/// parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Broken;

/// The end-session parameters, each at most once and within its cap.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Params {
    pub hint: Option<String>,
    pub post_logout: Option<String>,
    pub state: Option<String>,
    pub client_id: Option<ClientId>,
}

/// `name`'s value: absent, or sent once with an empty value, is `None`.
fn one(pairs: &[(String, String)], name: &str, max: usize) -> Result<Option<String>, Broken> {
    let mut hits = pairs.iter().filter(|(k, _)| k == name);
    match (hits.next(), hits.next()) {
        (None, _) => Ok(None),
        (Some(_), Some(_)) => Err(Broken),
        (Some((_, v)), None) if v.is_empty() => Ok(None),
        (Some((_, v)), None) if v.len() <= max => Ok(Some(v.clone())),
        _ => Err(Broken),
    }
}

/// Reads the parameters from decoded form pairs (the size caps and the repeat rule). Other
/// names are not this endpoint's.
///
/// # Errors
/// [`Broken`] for a repeated or oversized value, or a `client_id` that is not an id.
pub fn parse(pairs: &[(String, String)]) -> Result<Params, Broken> {
    Ok(Params {
        hint: one(pairs, "id_token_hint", bearer::MAX_TOKEN)?,
        post_logout: one(pairs, "post_logout_redirect_uri", MAX_PARAM)?,
        state: one(pairs, "state", MAX_STATE)?,
        client_id: one(pairs, "client_id", MAX_PARAM)?
            .map(|v| ClientId::parse(&v).map_err(|_| Broken))
            .transpose()?,
    })
}

/// The URI of app client `client` that equals `uri` byte for byte.
#[must_use]
pub fn registered_logout(cfg: &RealmConfig, client: &ClientId, uri: &str) -> Option<RedirectUri> {
    let entry =
        (cfg.clients.iter()).find(|c| c.client_id == *client && c.kind == ClientKind::App)?;
    (entry.post_logout_redirect_uris.iter())
        .find(|u| u.as_str() == uri)
        .cloned()
}

/// The kept post-logout URI for the client the request is about.
fn kept(realm: &RealmCtx, client: Option<&ClientId>, uri: Option<&str>) -> Option<RedirectUri> {
    registered_logout(&realm.config, client?, uri?)
}

/// Everything one request needs.
struct Ask<'a> {
    state: &'a AppState,
    realm: &'a RealmCtx,
    ctx: PageCtx,
    origin: Origin,
    headers: &'a HeaderMap,
}

impl Ask<'_> {
    fn page(&self, page: &Page) -> Response {
        respond(page, &self.ctx, &self.realm.logger)
    }

    fn unavailable(&self, e: &nbm_types::NbmError) -> Response {
        unavailable(self.realm, &self.ctx, ROUTE, e)
    }

    /// Ends `live` (if any), then redirects to the kept URI or shows the signed-out page.
    async fn finish(
        self,
        live: Option<SessionCtx>,
        client: Option<ClientId>,
        p: &Params,
    ) -> Response {
        let ended = live.is_some();
        if let Some(s) = live {
            let (user, hash, now) = (s.user_id, s.hash, self.realm.clock.now());
            let at = self.origin.clone();
            let done = staged_write_with(self.realm, move |tx| {
                crate::account::actions::end_own_session(tx, &at, user, &hash, now)
            })
            .await;
            if let Err(e) = done {
                return self.unavailable(&e);
            }
        }
        let uri = kept(self.realm, client.as_ref(), p.post_logout.as_deref());
        let mut resp = match uri {
            Some(u) => self.redirect(&u, p.state.as_deref()),
            None => self.page(&Page::SignedOut),
        };
        if ended {
            let clear = cookie::clear_session(&self.realm.slug);
            resp.headers_mut().append(SET_COOKIE, clear);
        }
        resp
    }

    /// `303` to `uri`, with `state` when it was given. No `iss`: the contract adds none.
    fn redirect(&self, uri: &RedirectUri, state: Option<&str>) -> Response {
        let query = state.map(|s| {
            let q = form_urlencoded::Serializer::new(String::new())
                .append_pair("state", s)
                .finish();
            format!("?{q}")
        });
        let to = format!("{}{}", uri.as_str(), query.unwrap_or_default());
        match HeaderValue::try_from(to) {
            Ok(v) => (StatusCode::SEE_OTHER, [(LOCATION, v)]).into_response(),
            Err(_) => {
                self.realm.logger.emit_coalesced(
                    "end_session_redirect_unbuildable",
                    Line::new(
                        Level::Error,
                        "end_session_redirect_unbuildable",
                        format!(
                            "route {ROUTE}: the redirect Location is not a valid header value; a \
                             registered post-logout URI broke its validation invariant"
                        ),
                    ),
                );
                self.page(&Page::Error(StatusCode::INTERNAL_SERVER_ERROR))
            }
        }
    }

    async fn current(&self) -> Result<Option<SessionCtx>, Response> {
        session::current(self.realm, self.headers)
            .await
            .map_err(|e| self.unavailable(&e))
    }

    /// A GET or an RP POST.
    async fn rp(self, p: Params) -> Response {
        let mut client = p.client_id;
        if let Some(token) = &p.hint {
            match bearer::verify_id_hint(self.realm, token) {
                Ok(h) => {
                    if client.is_some_and(|c| c != h.aud) {
                        return self.page(&BROKEN);
                    }
                    client = Some(h.aud);
                    let live = match self.current().await {
                        Ok(l) => l,
                        Err(r) => return r,
                    };
                    if let Some(s) = live.filter(|s| s.public_sid == h.sid) {
                        return self.finish(Some(s), client, &p).await;
                    }
                }
                Err(Invalid("iss")) => return self.page(&BROKEN),
                Err(Invalid(reason)) => bearer::log_refused(self.realm, ROUTE, reason),
            }
        }
        let uri = kept(self.realm, client.as_ref(), p.post_logout.as_deref());
        page::confirm(
            self.state,
            self.realm,
            self.ctx,
            self.headers,
            (uri, p.state, client),
        )
    }

    /// The confirmation POST: `Origin`, then the form token, then the sign-out.
    async fn confirmed(self, pairs: &[(String, String)], token: Option<&str>) -> Response {
        let host_ok = cookies::origin_matches(self.headers, &self.realm.host);
        let bound = page::bound_name(self.realm, self.headers);
        let purpose = FormPurpose::EndSession;
        let token_ok = token.is_some_and(|t| {
            (self.realm).form_token_ok(self.state.mac(), self.headers, purpose, &bound, t)
        });
        if !host_ok || !token_ok {
            return self.page(&Page::Error(StatusCode::FORBIDDEN));
        }
        let Ok(p) = parse(pairs) else {
            return self.page(&BROKEN);
        };
        let live = match self.current().await {
            Ok(l) => l,
            Err(r) => return r,
        };
        let client = p.client_id;
        let realm = self.realm;
        let name = cookie::session_name(&realm.slug);
        let stale = live.is_none() && cookies::cookie(self.headers, &name).is_some();
        let mut resp = self.finish(live, client, &p).await;
        if stale {
            let clear = cookie::clear_session(&realm.slug);
            resp.headers_mut().append(SET_COOKIE, clear);
        }
        resp
    }
}

/// The decoded pairs of the query (GET) or the form body (POST); `None` for a body that is
/// not a form or is too large.
async fn pairs_of(req: Request) -> Option<(Method, HeaderMap, Vec<(String, String)>)> {
    let (parts, body) = req.into_parts();
    let raw = if parts.method == Method::POST {
        let form = (parts.headers.get(CONTENT_TYPE))
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';').next().is_some_and(|m| {
                    m.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            });
        if !form {
            return None;
        }
        axum::body::to_bytes(body, MAX_BODY).await.ok()?.to_vec()
    } else {
        parts.uri.query().unwrap_or_default().as_bytes().to_vec()
    };
    let pairs = form_urlencoded::parse(&raw).into_owned().collect();
    Some((parts.method, parts.headers, pairs))
}

#[allow(clippy::too_many_arguments)]
async fn end_session(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: PageCtx,
    ip: ClientIp,
    rid: RequestId,
    req: Request,
) -> Response {
    let origin = Origin::new(&realm, &ip, &rid);
    let Some((method, headers, pairs)) = pairs_of(req).await else {
        return respond(&BROKEN, &ctx, &realm.logger);
    };
    let ask = Ask {
        state: &state,
        realm: &realm,
        ctx,
        origin,
        headers: &headers,
    };
    let mut tokens = pairs
        .iter()
        .filter(|(k, _)| k == "form_token")
        .map(|(_, v)| v.as_str());
    let (first, second) = (tokens.next(), tokens.next());
    if method == Method::POST && first.is_some() {
        let token = first.filter(|_| second.is_none());
        return ask.confirmed(&pairs, token).await;
    }
    match parse(&pairs) {
        Ok(p) => ask.rp(p).await,
        Err(Broken) => ask.page(&BROKEN),
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/end-session", get(end_session).post(end_session))
}

#[cfg(test)]
#[path = "flow_tests.rs"]
mod flow_tests;
#[cfg(test)]
#[path = "params_tests.rs"]
mod params_tests;

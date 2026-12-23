//! `GET|POST /__boxmunge/gate/signout` on a protected host. `GET` shows a
//! confirmation page and writes nothing, so a cross-site link cannot end a session; `POST`
//! acts, and only with this host's `Origin` and a form token bound to the gate cookie.
//!
//! Signing out of a gate ends the realm session behind the gate row: the session,
//! its session-bound families and every gate session of it, through the one function the
//! account page and end-session use. A stale gate row only clears the browser's cookie.
//!
//! Never logged: the cookie, the form token or the body.
use crate::audit_origin::Origin;
use crate::cookies::{self, BoundCookie, FormPurpose, FormToken};
use crate::gate::{self, cookie};
use crate::http::gate_host::{GateHostCtx, RealmState};
use crate::http::page;
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::{CspNonce, SameOriginReferrer};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::pages::msg::Msg;
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::cookie::hash;
use crate::stage::staged_write_with;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use nbm_store::gate::{self as store_gate, GateHit};
use nbm_types::{ErrorCode, Host, NbmError};
use std::sync::Arc;

/// The route, which the confirmation form posts back to.
pub const PATH: &str = "/__boxmunge/gate/signout";

/// Nothing to end: no usable gate cookie, or its row is gone (`200`, a link to `/`).
const NONE: Page = Page::GateLink {
    status: StatusCode::OK,
    marker: "gate-signout-none",
    title: Msg::GateSignoutNoneTitle,
    text: Msg::GateSignoutNoneText,
    link: Msg::GateSignoutNoneLink,
};

struct Signout<'a> {
    state: &'a AppState,
    realm: &'a RealmCtx,
    host: &'a Host,
    nonce: &'a CspNonce,
    rid: RequestId,
}

/// The realm, or the page for a realm that cannot serve: the same answers as the callback.
fn serving<'a>(ctx: &'a GateHostCtx, nonce: &CspNonce) -> Result<&'a RealmCtx, Response> {
    ctx.realm.as_ref().ok_or_else(|| match ctx.state {
        RealmState::Maintenance => page::builtin(&gate::RESTORING, nonce),
        RealmState::Ready => page::maintenance(nonce),
    })
}

pub async fn get(
    State(state): State<AppState>,
    ctx: GateHostCtx,
    headers: HeaderMap,
    nonce: CspNonce,
    rid: RequestId,
) -> Response {
    let realm = match serving(&ctx, &nonce) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let so = Signout {
        state: &state,
        realm,
        host: &ctx.host,
        nonce: &nonce,
        rid,
    };
    if let Some(hider) = cookies::gate_hider(&headers) {
        return gate::cookie_unreadable(&state, realm, &nonce, &hider);
    }
    so.confirm(cookie::read(&headers)).await
}

#[allow(clippy::too_many_arguments)]
pub async fn post(
    State(state): State<AppState>,
    ctx: GateHostCtx,
    headers: HeaderMap,
    ip: ClientIp,
    nonce: CspNonce,
    rid: RequestId,
    body: Bytes,
) -> Response {
    let realm = match serving(&ctx, &nonce) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let so = Signout {
        state: &state,
        realm,
        host: &ctx.host,
        nonce: &nonce,
        rid,
    };
    if let Some(hider) = cookies::gate_hider(&headers) {
        return gate::cookie_unreadable(&state, realm, &nonce, &hider);
    }
    let origin = Origin::new(realm, &ip, &so.rid);
    so.act(&headers, &body, origin).await
}

/// The `form_token` of a form body: exactly one, and the body must be a form.
fn form_token(headers: &HeaderMap, body: &[u8]) -> Option<String> {
    let is_form = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return None;
    }
    let mut tokens = form_urlencoded::parse(body).filter(|(k, _)| k == "form_token");
    match (tokens.next(), tokens.next()) {
        (Some((_, t)), None) => Some(t.into_owned()),
        _ => None,
    }
}

impl Signout<'_> {
    fn ctx(&self) -> PageCtx {
        PageCtx::gate(self.nonce.clone(), Arc::clone(&self.realm.config))
    }

    fn page(&self, page: &Page) -> Response {
        respond(page, &self.ctx(), self.state.logger())
    }

    /// The live gate row behind `value` on this host, in one keyed read.
    async fn row(&self, value: &str) -> Result<Option<GateHit>, NbmError> {
        let (ch, host) = (hash(value), self.host.clone());
        let (now, epoch) = (self.realm.clock.now(), self.realm.restore_epoch);
        let hit = (self.realm.store)
            .read(move |tx| store_gate::lookup(tx, &ch, &host, now, epoch))
            .await?;
        Ok(hit.filter(|h| h.live))
    }

    /// `GET`: the confirmation page when the cookie opens a live gate row, else the notice.
    /// Nothing is written and no cookie is set.
    async fn confirm(&self, value: Option<&str>) -> Response {
        let Some(value) = value else {
            return self.page(&NONE);
        };
        match self.row(value).await {
            Ok(Some(_)) => match self.token(value) {
                Ok(form_token) => {
                    let page =
                        Page::GateSignoutConfirm(crate::pages::GateSignoutView { form_token });
                    // After the `303` to `/`, the proxy's check sends the browser on to the
                    // realm's auth host; `form-action` covers every hop of that redirect chain.
                    let auth = format!("https://{}", self.realm.config.realm.auth_host);
                    let ctx = match crate::mw::headers::Origin::parse(&auth) {
                        Ok(o) => self.ctx().with_form_action(o),
                        Err(e) => return self.fail(&e),
                    };
                    let mut resp = respond(&page, &ctx, self.state.logger());
                    // The form's `POST` is checked against `Origin`, which a `no-referrer`
                    // page makes the browser send as null.
                    resp.extensions_mut().insert(SameOriginReferrer);
                    resp
                }
                Err(e) => self.down(&e),
            },
            Ok(None) => self.page(&NONE),
            Err(e) => self.fail(&e),
        }
    }

    /// A form token bound to the gate cookie `value`.
    fn token(&self, value: &str) -> Result<String, NbmError> {
        let bound = BoundCookie::new(value)?;
        let (purpose, now) = (FormPurpose::GateSignout, self.realm.clock.now());
        Ok(FormToken::issue(
            self.state.mac(),
            purpose,
            &self.realm.realm_id,
            bound,
            now,
        ))
    }

    /// `POST`: `Origin`, then the form token, then the sign-out.
    async fn act(&self, headers: &HeaderMap, body: &[u8], origin: Origin) -> Response {
        let mac = self.state.mac();
        let ok = cookies::origin_matches(headers, self.host)
            && form_token(headers, body).is_some_and(|t| {
                (self.realm).form_token_ok(mac, headers, FormPurpose::GateSignout, cookie::GATE, &t)
            });
        let Some(value) = cookie::read(headers).filter(|_| ok) else {
            return self.page(&Page::Error(StatusCode::FORBIDDEN));
        };
        let (ch, host) = (hash(value), self.host.clone());
        let (now, epoch) = (self.realm.clock.now(), self.realm.restore_epoch);
        let done = staged_write_with(self.realm, move |tx| {
            let hit = store_gate::lookup(tx, &ch, &host, now, epoch)?;
            store_gate::delete(tx, &ch, &host)?;
            match hit.filter(|h| h.live) {
                Some(h) => crate::account::actions::end_own_session(
                    tx,
                    &origin,
                    h.user_id,
                    &h.session_hash,
                    now,
                ),
                None => Ok(((), Vec::new())),
            }
        })
        .await;
        if let Err(e) = done {
            return self.fail(&e);
        }
        let mut resp = (
            StatusCode::SEE_OTHER,
            [(LOCATION, HeaderValue::from_static("/"))],
        )
            .into_response();
        resp.headers_mut().append(SET_COOKIE, cookie::clear());
        resp
    }

    fn fail(&self, e: &NbmError) -> Response {
        if e.code == ErrorCode::RealmNotReady {
            return page::builtin(&gate::RESTORING, self.nonce);
        }
        self.down(e)
    }

    /// A store error: logged, then `503` in the realm's look.
    fn down(&self, e: &NbmError) -> Response {
        let realm = self.realm;
        self.state.logger().emit_coalesced(
            &format!("gate_signout_failed {}", realm.realm_id),
            Line::new(
                Level::Error,
                "gate_signout_failed",
                format!(
                    "the gate sign-out failed: {}: {}",
                    e.code.as_str(),
                    e.message
                ),
            )
            .request_id(self.rid.0)
            .realm(&realm.slug),
        );
        self.page(&Page::Maintenance)
    }
}

#[cfg(test)]
#[path = "signout_tests.rs"]
mod tests;

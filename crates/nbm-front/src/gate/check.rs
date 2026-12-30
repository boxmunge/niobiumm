//! `GET /gate/check?route=<route_id>` (contract §5.1), reached only through the proxy's
//! `forward_auth`. The rows are evaluated in the contract's order; the first that applies
//! answers. Every error path is a non-`200`, and the headers layer marks each `no-store`.
//!
//! Cost (spec §8): one registry and one configuration lookup in memory, then one keyed store
//! read. A write happens only to delete a stale gate row (row 7) or, at most once a minute
//! per session, to record activity (row 9). Signer health is consulted only to start a
//! sign-in (row 6 navigation), never for an existing gate session.
//!
//! Never logged: the cookie, `X-Forwarded-Uri`, the query, `state`, `nonce` or the verifier.
use crate::cookies;
use crate::gate::{self, cookie, redirect};
use crate::http::gate_host::{self, RealmState, Unresolved};
use crate::http::page;
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::mw::request_id::{LogRealm, RequestId};
use crate::pages::{respond, GateForbiddenView, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::{self, cookie::hash};
use axum::extract::{RawQuery, State};
use axum::http::header::{ACCEPT, CONTENT_TYPE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use nbm_store::gate::{self as store_gate, GateHit};
use nbm_store::sessions::{self, TOUCH_INTERVAL};
use nbm_store::{ClientKind, GateRouteEntry, RealmConfig, RoleState};
use nbm_types::{ClientId, ErrorCode, Host, NbmError, RoleName, RouteId};
use std::sync::Arc;

/// How the request the proxy is asking about counts (contract §5.1, Classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Navigation,
    Other,
}

/// `GET` or `HEAD`, and either `Sec-Fetch-Mode: navigate`, or no `Sec-Fetch-Mode` and an
/// `Accept` containing `text/html`. `method` is the forwarded one.
#[must_use]
pub fn classify(method: &Method, headers: &HeaderMap) -> Nav {
    if method != Method::GET && method != Method::HEAD {
        return Nav::Other;
    }
    let mut modes = headers.get_all("sec-fetch-mode").iter();
    let nav = match (modes.next(), modes.next()) {
        (Some(m), None) => m.as_bytes() == b"navigate",
        (None, _) => headers
            .get_all(ACCEPT)
            .iter()
            .any(|a| a.to_str().is_ok_and(|a| a.contains("text/html"))),
        (Some(_), Some(_)) => false,
    };
    if nav {
        Nav::Navigation
    } else {
        Nav::Other
    }
}

/// The value of header `name` when it is present exactly once and UTF-8.
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => std::str::from_utf8(v.as_bytes()).ok(),
        _ => None,
    }
}

/// The `route` query parameter when it is present exactly once.
fn route_param(query: Option<&str>) -> Option<String> {
    let mut found = None;
    for (k, v) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        if k == "route" {
            if found.is_some() {
                return None;
            }
            found = Some(v.into_owned());
        }
    }
    found
}

/// What the forwarded headers say about the request being checked (row 2).
struct Forwarded<'a> {
    host: &'a str,
    method: Method,
    uri: &'a str,
}

fn forwarded(headers: &HeaderMap) -> Option<Forwarded<'_>> {
    Some(Forwarded {
        host: single(headers, "x-forwarded-host")?,
        method: Method::from_bytes(single(headers, "x-forwarded-method")?.as_bytes()).ok()?,
        uri: single(headers, "x-forwarded-uri")?,
    })
}

/// The request being decided, once rows 2 and 3 have passed.
struct Req<'a> {
    state: &'a AppState,
    nonce: &'a CspNonce,
    rid: RequestId,
    host: Host,
    route: RouteId,
    nav: Nav,
    /// The raw `X-Forwarded-Uri`; only [`redirect::return_path`] reads it.
    uri: &'a str,
}

/// The handler. It has no realm extractor: the realm comes from `X-Forwarded-Host`.
pub async fn check(
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    nonce: CspNonce,
    rid: RequestId,
) -> Response {
    let (Some(fwd), Some(route)) = (forwarded(&headers), route_param(query.as_deref())) else {
        return page::builtin(&gate::MISCONFIGURED, &nonce);
    };
    let (Ok(host), Ok(route)) = (Host::parse(fwd.host), RouteId::parse(&route)) else {
        return page::builtin(&gate::UNSET, &nonce);
    };
    let ctx = match gate_host::resolve(&state, &host, Some(&rid)).await {
        Ok(ctx) => ctx,
        Err(Unresolved::UnknownHost) => return page::builtin(&gate::UNSET, &nonce),
        Err(Unresolved::Unavailable) => return page::maintenance(&nonce),
    };
    let req = Req {
        state: &state,
        nonce: &nonce,
        rid,
        host,
        route,
        nav: classify(&fwd.method, &headers),
        uri: fwd.uri,
    };
    let slug = ctx.slug.clone();
    let mut resp = req.answer(ctx, &headers).await;
    resp.extensions_mut().insert(LogRealm(slug));
    resp
}

fn find_route<'c>(
    cfg: &'c RealmConfig,
    host: &Host,
    route: &RouteId,
) -> Option<&'c GateRouteEntry> {
    cfg.gate_routes
        .iter()
        .find(|r| &r.host == host && &r.route_id == route)
}

/// The route's roles the member does not hold through the owning client's
/// allowed roles and the realm's active roles, in the route's order.
fn missing_roles(
    cfg: &RealmConfig,
    route: &GateRouteEntry,
    allowed: &[RoleName],
    held: &[RoleName],
) -> Vec<RoleName> {
    let active = |r: &RoleName| {
        cfg.roles
            .iter()
            .any(|e| &e.name == r && e.state == RoleState::Active)
    };
    route
        .roles
        .iter()
        .filter(|r| !(held.binary_search(r).is_ok() && allowed.contains(r) && active(r)))
        .cloned()
        .collect()
}

/// Row 6 for non-navigation: the JSON body is fixed by the contract.
fn sign_in_required(host: &Host) -> Response {
    let body = format!(
        "{{\"error\":\"sign_in_required\",\"message\":\"Sign in at https://{host}/ to continue.\"}}"
    );
    (
        StatusCode::UNAUTHORIZED,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

/// What the realm's configuration gives a ready check: the route and its owner's allowed
/// roles, and the gate client.
struct Plan<'c> {
    cfg: &'c RealmConfig,
    route: &'c GateRouteEntry,
    allowed: &'c [RoleName],
    gate_client: ClientId,
}

impl Req<'_> {
    /// Rows 3, 4 and 5, then the session rows.
    async fn answer(&self, ctx: gate_host::GateHostCtx, headers: &HeaderMap) -> Response {
        if let Some(cfg) = &ctx.config {
            if find_route(cfg, &self.host, &self.route).is_none() {
                return page::builtin(&gate::UNSET, self.nonce);
            }
        }
        if ctx.state != RealmState::Ready {
            return page::builtin(&gate::RESTORING, self.nonce);
        }
        let Some(realm) = ctx.realm else {
            // The configuration is missing or unusable; the cache has logged why.
            return page::maintenance(self.nonce);
        };
        let plan = match self.plan(&realm.config) {
            Ok(p) => p,
            Err(why) => {
                self.fault(&realm, "gate_misconfigured", why);
                return self.maintenance(&realm);
            }
        };
        match self.session_rows(&realm, &plan, headers).await {
            Ok(resp) => resp,
            Err(e) if e.code == ErrorCode::RealmNotReady => {
                page::builtin(&gate::RESTORING, self.nonce)
            }
            Err(e) => {
                let msg = format!("the gate check failed: {}: {}", e.code.as_str(), e.message);
                self.fault(&realm, "gate_check_failed", msg);
                self.maintenance(&realm)
            }
        }
    }

    fn plan<'c>(&self, cfg: &'c RealmConfig) -> Result<Plan<'c>, String> {
        let route = find_route(cfg, &self.host, &self.route)
            .ok_or_else(|| "the gate route vanished between two reads".to_owned())?;
        let owner = cfg
            .clients
            .iter()
            .find(|c| c.client_id == route.client_id)
            .ok_or_else(|| {
                format!(
                    "gate route {} on {} names client {}, which the configuration lacks",
                    route.route_id, route.host, route.client_id
                )
            })?;
        let mut gates = cfg.clients.iter().filter(|c| c.kind == ClientKind::Gate);
        let (Some(gate_client), None) = (gates.next(), gates.next()) else {
            return Err("the realm's configuration must hold exactly one gate client".to_owned());
        };
        Ok(Plan {
            cfg,
            route,
            allowed: &owner.allowed_roles,
            gate_client: gate_client.client_id,
        })
    }

    /// Rows 6 to 9: one keyed read; a write only for row 7 or the once-a-minute touch.
    async fn session_rows(
        &self,
        realm: &RealmCtx,
        plan: &Plan<'_>,
        headers: &HeaderMap,
    ) -> Result<Response, NbmError> {
        if let Some(hider) = cookies::gate_hider(headers) {
            return Ok(gate::cookie_unreadable(
                self.state, realm, self.nonce, &hider,
            ));
        }
        let Some(value) = cookie::read(headers) else {
            return self.sign_in(realm, plan, false);
        };
        let ch = hash(value);
        let (host, now, epoch) = (self.host.clone(), realm.clock.now(), realm.restore_epoch);
        // Whose access admin is removing; a record that can't be read refuses everyone.
        let Ok(ending) = crate::admin_busy::ending(realm) else {
            return Ok(page::error(StatusCode::SERVICE_UNAVAILABLE, self.nonce));
        };
        let hit = {
            let host = host.clone();
            realm
                .store
                .read(move |tx| store_gate::lookup(tx, &ch, &host, now, epoch))
                .await?
        };
        let Some(hit) = hit.filter(|h| !ending.member(&h.user_id, "gate session use")) else {
            return self.sign_in(realm, plan, true);
        };
        if !hit.live {
            // Row 7: the stale row goes in its own write, with no events.
            let host = host.clone();
            realm
                .store
                .write(move |tx| store_gate::delete(tx, &ch, &host))
                .await?;
            return self.sign_in(realm, plan, true);
        }
        // Contract 5.1: only a successful check is activity, so a refusal never touches.
        let missing = missing_roles(plan.cfg, plan.route, plan.allowed, &hit.roles);
        if !missing.is_empty() {
            return Ok(self.forbidden(realm, missing));
        }
        let mut hit = hit;
        if now.saturating_sub(hit.last_seen_at) >= TOUCH_INTERVAL {
            let idle = session::idle_seconds(realm)?;
            // The session may have ended since the read: decide again under the write lock.
            let fresh = realm
                .store
                .write(move |tx| {
                    let hit = store_gate::lookup(tx, &ch, &host, now, epoch)?;
                    match &hit {
                        Some(GateHit {
                            live: true,
                            session_hash,
                            ..
                        }) => {
                            sessions::touch(tx, session_hash, now, idle)?;
                        }
                        Some(_) => {
                            store_gate::delete(tx, &ch, &host)?;
                        }
                        None => {}
                    }
                    Ok(hit)
                })
                .await?;
            match fresh {
                Some(h) if h.live => hit = h,
                _ => return self.sign_in(realm, plan, true),
            }
        }
        let missing = missing_roles(plan.cfg, plan.route, plan.allowed, &hit.roles);
        if !missing.is_empty() {
            return Ok(self.forbidden(realm, missing));
        }
        // Row 9: no body, so no `Content-Type`; never an identity header.
        Ok(StatusCode::OK.into_response())
    }

    /// Rows 6 and 7: the sign-in redirect for navigation (when the signer is up),
    /// else the `401` JSON. `clear` drops the browser's dead gate cookie.
    fn sign_in(
        &self,
        realm: &RealmCtx,
        plan: &Plan<'_>,
        clear: bool,
    ) -> Result<Response, NbmError> {
        let mut resp = match self.nav {
            Nav::Other => sign_in_required(&self.host),
            Nav::Navigation if !self.state.signer_health().is_up() => gate::signer_down(self.nonce),
            Nav::Navigation => redirect::sign_in(
                self.state,
                realm,
                &plan.gate_client,
                &self.host,
                &self.route,
                redirect::return_path(Some(self.uri)),
            )?,
        };
        if clear {
            resp.headers_mut().append(SET_COOKIE, cookie::clear());
        }
        Ok(resp)
    }

    /// Row 8, for navigation and non-navigation alike.
    fn forbidden(&self, realm: &RealmCtx, missing: Vec<RoleName>) -> Response {
        let view = GateForbiddenView {
            missing,
            account_url: format!("https://{}/r/{}/account", realm.host, realm.slug),
        };
        let ctx = PageCtx::gate(self.nonce.clone(), Arc::clone(&realm.config));
        respond(&Page::GateForbidden(view), &ctx, self.state.logger())
    }

    /// Row 5 in the realm's look.
    fn maintenance(&self, realm: &RealmCtx) -> Response {
        let ctx = PageCtx::gate(self.nonce.clone(), Arc::clone(&realm.config));
        respond(&Page::Maintenance, &ctx, self.state.logger())
    }

    fn fault(&self, realm: &RealmCtx, event: &'static str, msg: String) {
        self.state.logger().emit_coalesced(
            &format!("{event} {}", realm.realm_id),
            Line::new(Level::Error, event, msg)
                .request_id(self.rid.0)
                .realm(&realm.slug),
        );
    }
}

#[cfg(test)]
#[path = "check_input_tests.rs"]
mod input_tests;
#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;

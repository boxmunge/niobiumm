//! The router: the middleware stack, `GET /healthz`, the realm and gate trees, and a `404`
//! page for everything else.
//!
//! Layer order, outermost first, is load-bearing: `request_id` → `headers` → `proxy_token` →
//! `token::shape_refusals` → `client_ip` → `source_share` → `body_limit` → `admission`.
//! Admission sits inside the body cap so a body still arriving holds no place among the
//! requests being served, and the source share sits outside both so one address cannot hold
//! all of either; it keys on the address the client-IP layer resolved. `X-Forwarded-For` is
//! trusted only because the proxy-token layer runs outside the client-IP layer; the headers and the
//! access line cover every refusal because those two layers run outside everything else.
//!
//! Rules for the endpoints added to the realm and gate trees:
//! - Every form `POST` checks `cookies::origin_matches` against the served host, except
//!   `/token`, `/enrol`, `/revoke`, `/userinfo` and an end-session request carrying `id_token_hint`
//!   (server-to-server or cross-site by design). Those exemptions are the endpoint's to
//!   apply; nothing here exempts anything.
//! - Transaction cookies are read through `RealmCtx::open_authz`, which looks the cookie up by
//!   the served realm's slug; form tokens through `RealmCtx::form_token_ok`, which fails a
//!   request without the bound cookie.
//! - Failure buckets: call `rate::check_failure` after the cheap validation of the request
//!   (shape, client id, form token) and before any credential work; record with
//!   `rate::record_failure` only on an actual failure. `RateKey::Ip` comes only from
//!   `ClientIp::rate_key`. Map every `Decision` with `page::throttle` (`429` + `Retry-After`).
//! - Logs carry route templates, registry ids and registry hosts only: never request data (a
//!   path, header, query, form field or body) in a message, and never in a coalescing key,
//!   which would let a client grow the key map.
use crate::health;
use crate::http::api_error::{wants_json, ApiError, PageCode};
use crate::http::state::AppState;
use crate::http::{brand, gate_host, realm};
use crate::mw::request_id::RouteLabel;
use crate::mw::{admission, body_limit, client_ip, headers, proxy_token, request_id, source_share};
use crate::pages::{rejections, respond, Page, PageCtx};
use crate::{account, admin, ceremony, gate, oidc};
use axum::extract::{MatchedPath, Request, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::middleware::{from_fn, from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::{any, get};
use axum::Router;

/// Every response a route produces carries its template for the access line.
async fn label(req: Request, next: Next) -> Response {
    let template = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| RouteLabel(m.as_str().into()));
    let mut resp = next.run(req).await;
    if let Some(t) = template {
        resp.extensions_mut().insert(t);
    }
    resp
}

/// The look is the request's: branded inside a realm or on a gate host, built-in elsewhere.
async fn error_page(state: AppState, ctx: PageCtx, status: StatusCode) -> Response {
    respond(&Page::Error(status), &ctx, state.logger())
}

async fn not_found(State(state): State<AppState>, ctx: PageCtx) -> Response {
    error_page(state, ctx, StatusCode::NOT_FOUND).await
}

/// axum adds the `Allow` header to what this returns.
async fn not_found_405(
    State(state): State<AppState>,
    ctx: PageCtx,
    headers: HeaderMap,
) -> Response {
    if wants_json(&headers) {
        return ApiError::of(PageCode::BadRequest).into_response(StatusCode::METHOD_NOT_ALLOWED);
    }
    error_page(state, ctx, StatusCode::METHOD_NOT_ALLOWED).await
}

/// The realm tree under `/r/{realm}`. The catch-all keeps the realm layer in front of every
/// realm path, so an unknown path in a known realm is still refused for the wrong `Host`.
/// A known path with the wrong method is a `405`: JSON for a JSON caller, else the error page.
fn realm_tree(state: &AppState, routes: Router<AppState>) -> Router<AppState> {
    routes
        .route("/{*rest}", any(not_found))
        .method_not_allowed_fallback(not_found_405)
        .route_layer(from_fn_with_state(state.clone(), rejections::layer))
        .layer(from_fn_with_state(state.clone(), realm::layer))
}

/// The gate tree under `/__boxmunge/gate` (gate hosts only).
fn gate_tree(state: &AppState) -> Router<AppState> {
    gate::routes()
        .route("/{*rest}", any(not_found))
        // `any` answers every method today; this keeps the gate's own routes (which will
        // not) on the error page.
        .method_not_allowed_fallback(not_found_405)
        .layer(from_fn_with_state(state.clone(), gate_host::layer))
}

/// The routes under `/r/{realm}`. Add realm routes here: `realm_tree` adds the catch-all, the
/// 405 fallback and the rejection layer after them, so only routes registered here get those.
fn realm_routes() -> Router<AppState> {
    Router::new()
        .route("/brand/{sha256}", get(brand::image))
        .merge(ceremony::routes())
        .merge(account::routes())
        .merge(admin::routes())
        .merge(oidc::routes())
}

/// The whole application.
pub fn build(state: AppState) -> Router {
    assemble(state, realm_routes())
}

/// The application with `realm_routes` mounted in the realm tree, ahead of its catch-all.
fn assemble(state: AppState, realm_routes: Router<AppState>) -> Router {
    let log = state.logger().clone();
    let app = Router::new()
        .route("/healthz", get(health::healthz))
        // Outside both trees: the realm comes from `X-Forwarded-Host`, not `Host`.
        .route("/gate/check", get(gate::check::check));
    // Debug builds only (spec §18.4): behind every layer below, the proxy token's included.
    #[cfg(feature = "containment-demo")]
    let app = app.merge(crate::containment::routes());
    app.nest("/r/{realm}", realm_tree(&state, realm_routes))
        .nest("/__boxmunge/gate", gate_tree(&state))
        .route_layer(from_fn(label))
        .fallback(not_found)
        .method_not_allowed_fallback(not_found_405)
        // `.layer` wraps what is already there: the last call is the outermost layer.
        .layer(admission::layer())
        .layer(body_limit::layer())
        .layer(source_share::layer_with(
            log.clone(),
            source_share::ShareLimits::PRODUCTION,
        ))
        // Outside the source share, so a request with no forwarded address gets the
        // misconfiguration answer, never a share's `503`.
        .layer(client_ip::layer(log.clone(), gate::misconfigured))
        // Outside the body cap, so `/token` answers even its `413` in the RFC 6749 shape.
        .layer(from_fn_with_state(log.clone(), oidc::token::shape_refusals))
        .layer(proxy_token::layer(state.proxy_token().clone()))
        .layer(headers::layer(log.clone()))
        .layer(request_id::layer(log))
        .with_state(state)
}

/// [`assemble`] for tests that mount probe routes through the full layer stack.
#[cfg(test)]
pub(crate) fn assemble_for_tests(state: AppState, realm_routes: Router<AppState>) -> Router {
    assemble(state, realm_routes)
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;

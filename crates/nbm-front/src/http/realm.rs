//! The realm layer on `/r/{realm}/…`: resolves the slug, checks the `Host`, cross-checks the
//! registry against the realm's configuration and the store's restore state, and hands the
//! endpoint a [`RealmCtx`]. Only realm ids the registry lists reach the configuration cache
//! and the store cache, so neither grows with what clients send.
use crate::cache::restore::Opened;
use crate::cache::Unavailable;
use crate::http::page::{self, wiring_bug};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::mw::request_id::{LogRealm, RequestId};
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use axum::body::Body;
use axum::extract::{FromRequestParts, OriginalUri, Request, State};
use axum::http::header::{CONTENT_TYPE, HOST, RETRY_AFTER};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use nbm_store::{RealmConfig, RegistryEntry, RegistryState};
use nbm_types::{canonical_json, RealmSlug};
use std::sync::Arc;

/// The single `Host` header's bytes, or `None` when it is absent or repeated.
pub(crate) fn single_host(headers: &HeaderMap) -> Option<&[u8]> {
    let mut all = headers.get_all(HOST).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => Some(v.as_bytes()),
        _ => None,
    }
}

/// The field on which the registry and the configuration disagree, if any. The configuration
/// wins: the realm answers `503` until `admin` rewrites the registry.
pub(crate) fn cross_check(
    entry: &RegistryEntry,
    slug: &RealmSlug,
    cfg: &RealmConfig,
) -> Result<(), (Unavailable, &'static str)> {
    let r = &cfg.realm;
    let field = if r.realm_id != entry.realm_id {
        "realm_id"
    } else if &r.slug != slug {
        "slug"
    } else if r.auth_host != entry.auth_host {
        "auth_host"
    } else {
        return Ok(());
    };
    Err((Unavailable::Disagrees, field))
}

/// The last path segments of the endpoints a server (not a browser) calls. A realm that is not
/// ready answers them with a JSON refusal, not the maintenance page.
pub(crate) const BACK_CHANNEL: [&str; 4] = ["token", "enrol", "revoke", "userinfo"];

/// The `503` a back-channel caller can parse.
fn back_channel_unavailable() -> Response {
    let body = canonical_json(&serde_json::json!({
        "error": "temporarily_unavailable",
        "error_description": "The identity service is not ready for this realm.",
    }));
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(RETRY_AFTER, HeaderValue::from_static("2"));
    resp.extensions_mut()
        .insert(crate::oidc::token::OAuthShaped);
    resp
}

/// Whether `path` is exactly `/r/<realm>/<endpoint>` for a back-channel endpoint.
fn is_back_channel(path: &str) -> bool {
    path.strip_prefix("/r/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, tail)| BACK_CHANNEL.contains(&tail))
}

/// A not-ready or unavailable realm answers a back-channel path with JSON, not a page.
fn for_caller(r: Refusal, parts: &Parts) -> Refusal {
    let back = parts
        .extensions
        .get::<OriginalUri>()
        .is_some_and(|u| is_back_channel(u.path()));
    match r {
        Refusal::Maintenance(_) | Refusal::Restoring | Refusal::Unavailable if back => {
            Refusal::BackChannel
        }
        r => r,
    }
}

enum Refusal {
    NotFound,
    /// `503` error page; the reason was logged.
    Unavailable,
    /// `503` maintenance page in the realm's look.
    Maintenance(Arc<RealmConfig>),
    /// `503` maintenance page in the default look, for a realm that isn't ready and has no
    /// configuration yet (a rebuilt box before finalise, say). Not a fault, so no log line.
    Restoring,
    /// `503` JSON for a back-channel path of a realm that is not ready.
    BackChannel,
}

fn line(parts: &Parts, level: Level, event: &'static str, msg: String) -> Line {
    let mut l = Line::new(level, event, msg);
    if let Some(id) = parts.extensions.get::<RequestId>() {
        l = l.request_id(id.0);
    }
    l
}

/// Steps 1–4: the slug, the registry entry and the `Host`. Nothing request-supplied reaches a
/// cache key before the registry has vouched for it.
fn locate(
    state: &AppState,
    parts: &Parts,
    raw: &str,
) -> Result<(RealmSlug, RegistryEntry), Refusal> {
    let slug = RealmSlug::parse(raw).map_err(|_| Refusal::NotFound)?;
    let registry = state.registry().get().map_err(|_| Refusal::Unavailable)?;
    let entry = registry.slugs.get(&slug).ok_or(Refusal::NotFound)?.clone();
    // Byte-for-byte: lower case, no port, exactly one header.
    if single_host(&parts.headers) != Some(entry.auth_host.as_str().as_bytes()) {
        return Err(Refusal::NotFound);
    }
    Ok((slug, entry))
}

/// Steps 5–8: the configuration, the cross-check and the restore state.
async fn admit(
    state: &AppState,
    parts: &Parts,
    slug: &RealmSlug,
    entry: RegistryEntry,
) -> Result<RealmCtx, Refusal> {
    let id = entry.realm_id;
    let config = match state.configs().get(&id) {
        Ok(Some(c)) => c,
        Ok(None) if entry.state != RegistryState::Ready => return Err(Refusal::Restoring),
        Ok(None) => {
            state.logger().emit_coalesced(
                &format!("config_missing {id}"),
                line(
                    parts,
                    Level::Error,
                    "config_missing",
                    format!("the registry lists realm {id} but its configuration file is missing"),
                )
                .realm(slug),
            );
            return Err(Refusal::Unavailable);
        }
        Err(_) => return Err(Refusal::Unavailable),
    };
    if let Err((_, field)) = cross_check(&entry, slug, &config) {
        state.logger().emit_coalesced(
            &format!("registry_disagrees {id}"),
            line(
                parts,
                Level::Error,
                "registry_disagrees",
                format!(
                    "the registry and the configuration of realm {id} disagree on {field}; \
                     the configuration wins and the realm answers 503 until admin rewrites the registry"
                ),
            )
            .realm(slug),
        );
        return Err(Refusal::Unavailable);
    }
    if entry.state != RegistryState::Ready {
        return Err(Refusal::Maintenance(config));
    }
    let (store, opened) = match state.stores().get(&id).await {
        Ok(v) => v,
        Err(e) => {
            state.logger().emit_coalesced(
                &format!("store_unavailable {id}"),
                line(parts, Level::Error, "store_unavailable", e.message).realm(slug),
            );
            return Err(Refusal::Unavailable);
        }
    };
    // Only a ready store yields the values a request may use.
    let Opened::Ready {
        restore_epoch,
        rate_salt,
    } = opened
    else {
        return Err(Refusal::Maintenance(config));
    };
    Ok(RealmCtx::assemble(
        state,
        id,
        slug.clone(),
        entry.auth_host,
        config,
        store,
        restore_epoch,
        rate_salt,
    ))
}

/// The middleware on the nested `/r/{realm}` router (`from_fn_with_state`).
pub async fn layer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let Some(nonce) = parts.extensions.get::<CspNonce>().cloned() else {
        return wiring_bug(&state, &parts, "the CSP nonce");
    };
    // The segment as sent, not percent-decoded: `/r/sh%6fp/…` is not realm `shop`.
    let raw = parts
        .extensions
        .get::<OriginalUri>()
        .and_then(|u| u.path().strip_prefix("/r/"))
        .and_then(|rest| rest.split('/').next())
        .map(str::to_owned);
    let Some(raw) = raw else {
        return wiring_bug(&state, &parts, "the original realm path");
    };
    let (slug, entry) = match locate(&state, &parts, &raw) {
        Ok(v) => v,
        Err(r) => return refuse(&state, for_caller(r, &parts), &nonce, None),
    };
    let ctx = match admit(&state, &parts, &slug, entry).await {
        Ok(c) => c,
        Err(r) => return refuse(&state, for_caller(r, &parts), &nonce, Some(slug)),
    };
    parts.extensions.insert(ctx);
    let mut resp = next.run(Request::from_parts(parts, body)).await;
    resp.extensions_mut().insert(LogRealm(slug));
    resp
}

fn refuse(state: &AppState, r: Refusal, nonce: &CspNonce, slug: Option<RealmSlug>) -> Response {
    let mut resp = match r {
        Refusal::BackChannel => back_channel_unavailable(),
        Refusal::NotFound => page::error(StatusCode::NOT_FOUND, nonce),
        Refusal::Unavailable => page::error(StatusCode::SERVICE_UNAVAILABLE, nonce),
        Refusal::Restoring => page::maintenance(nonce),
        Refusal::Maintenance(config) => respond(
            &Page::Maintenance,
            &PageCtx::realm(nonce.clone(), config),
            state.logger(),
        ),
    };
    if let Some(s) = slug {
        resp.extensions_mut().insert(LogRealm(s));
    }
    resp
}

/// The [`RealmCtx`] the realm layer resolved. A handler that asks for it outside that layer is
/// a wiring bug: `500` and an error line.
impl FromRequestParts<AppState> for RealmCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        parts
            .extensions
            .get::<RealmCtx>()
            .cloned()
            .ok_or_else(|| wiring_bug(state, parts, "the realm context"))
    }
}

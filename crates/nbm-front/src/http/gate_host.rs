//! The gate-host layer on `/__boxmunge/gate/…`: the `Host` must be a gate host the registry
//! lists, else `404`. The realm's readiness is passed on, not acted on: what the gate answers
//! while a realm is out of service belongs to the gate endpoints. Every response past the host
//! check names the realm in the access line. [`resolve`] is the same lookup for the check
//! endpoint, which finds its host in `X-Forwarded-Host`.
use crate::cache::restore::Opened;
use crate::http::page::{self, wiring_bug};
use crate::http::realm::{cross_check, single_host};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::mw::request_id::{LogRealm, RequestId};
use crate::realm_ctx::RealmCtx;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use nbm_store::{RealmConfig, Registry, RegistryState};
use nbm_types::{Host, RealmId, RealmSlug};
use std::sync::Arc;

/// Whether the realm is in service in this process: the registry says ready and front's own
/// restore checks pass. Gate endpoints serve only a `Ready` realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealmState {
    Ready,
    /// Awaiting finalise, or the store or journal is newer than this build.
    Maintenance,
}

/// The realm a gate host belongs to. `config` is `None` when the configuration is missing or
/// unusable (the cache has logged why); gate endpoints must then fail closed. `realm` is
/// `Some` exactly when `state` is `Ready` and `config` is `Some`; its `host` is the auth host.
#[derive(Clone)]
pub struct GateHostCtx {
    pub realm_id: RealmId,
    pub slug: RealmSlug,
    pub host: Host,
    pub config: Option<Arc<RealmConfig>>,
    pub state: RealmState,
    pub realm: Option<RealmCtx>,
}

/// Why a host did not resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unresolved {
    /// No gate host in the registry: `404`.
    UnknownHost,
    /// The registry, the configuration or the store could not be used (logged): `503`.
    Unavailable,
}

/// The realm that owns gate host `host`, with its context when it is ready.
///
/// # Errors
/// [`Unresolved::UnknownHost`] for a host the registry does not list;
/// [`Unresolved::Unavailable`] for an unreadable registry, a missing slug, a registry that
/// disagrees with the configuration, or a store error.
pub async fn resolve(
    state: &AppState,
    host: &Host,
    rid: Option<&RequestId>,
) -> Result<GateHostCtx, Unresolved> {
    let line = |level, event, msg: String| {
        let l = Line::new(level, event, msg);
        match rid {
            Some(id) => l.request_id(id.0),
            None => l,
        }
    };
    let Ok(registry) = state.registry().get() else {
        return Err(Unresolved::Unavailable);
    };
    let Some(realm_id) = registry.gate_hosts.get(host).copied() else {
        return Err(Unresolved::UnknownHost);
    };
    // A host is one realm's gate host and nothing else: any other claim on it (an auth host,
    // or another realm's configuration listing it) is ambiguous, and an ambiguous host is
    // refused. So is a host that another realm's configuration, now unusable, listed when it
    // last loaded.
    if let Some(why) = claimed_elsewhere(state, &registry, host, realm_id) {
        state.logger().emit_coalesced(
            &format!("gate_host_ambiguous {host}"),
            line(
                Level::Error,
                "registry_disagrees",
                format!("the gate host {host} {why}; it answers 503 until admin rewrites the registry or the configuration can be read"),
            ),
        );
        return Err(Unresolved::Unavailable);
    }
    let Some((slug, entry)) = registry.slugs.iter().find(|(_, e)| e.realm_id == realm_id) else {
        state.logger().emit_coalesced(
            &format!("gate_without_slug {realm_id}"),
            line(
                Level::Error,
                "registry_invalid",
                format!("the registry lists a gate host for realm {realm_id} but no slug for it"),
            ),
        );
        return Err(Unresolved::Unavailable);
    };
    let config = state.configs().get(&realm_id).ok().flatten();
    // The configuration wins: any disagreement with the registry is a 503.
    if let Some(cfg) = &config {
        if let Err((_, field)) = cross_check(entry, slug, cfg) {
            state.logger().emit_coalesced(
                &format!("registry_disagrees {realm_id}"),
                line(
                    Level::Error,
                    "registry_disagrees",
                    format!(
                        "the registry and the configuration of realm {realm_id} disagree on \
                         {field}; the configuration wins and the realm answers 503 until \
                         admin rewrites the registry"
                    ),
                )
                .realm(slug),
            );
            return Err(Unresolved::Unavailable);
        }
        if !cfg.gate_routes.iter().any(|r| &r.host == host) {
            state.logger().emit_coalesced(
                &format!("registry_disagrees_gate {realm_id}"),
                line(
                    Level::Error,
                    "registry_disagrees",
                    format!(
                        "the registry lists gate host {host} for realm {realm_id} but its \
                         configuration has no gate route for it; the realm answers 503 until \
                         admin rewrites the registry"
                    ),
                )
                .realm(slug),
            );
            return Err(Unresolved::Unavailable);
        }
    }
    let mut realm = None;
    let realm_state = if entry.state == RegistryState::Ready {
        match state.stores().get(&realm_id).await {
            Ok((
                store,
                Opened::Ready {
                    restore_epoch,
                    rate_salt,
                },
            )) => {
                realm = config.as_ref().map(|cfg| {
                    RealmCtx::assemble(
                        state,
                        realm_id,
                        slug.clone(),
                        entry.auth_host.clone(),
                        Arc::clone(cfg),
                        store,
                        restore_epoch,
                        rate_salt,
                    )
                });
                RealmState::Ready
            }
            Ok((_, Opened::NotReady(_))) => RealmState::Maintenance,
            Err(e) => {
                state.logger().emit_coalesced(
                    &format!("store_unavailable {realm_id}"),
                    line(Level::Error, "store_unavailable", e.message).realm(slug),
                );
                return Err(Unresolved::Unavailable);
            }
        }
    } else {
        RealmState::Maintenance
    };
    Ok(GateHostCtx {
        realm_id,
        slug: slug.clone(),
        host: host.clone(),
        config,
        state: realm_state,
        realm,
    })
}

/// Why `host`, which the registry gives to `owner`, may belong elsewhere; `None` when nothing
/// else claims it.
///
/// Another realm whose configuration cannot be used now is taken to claim what its last good
/// configuration claimed, and with none loaded yet, what the registry gives it (which is not
/// `host`). So an unusable configuration holds back only the hosts it is known to claim, not
/// every realm's gate hosts; while it stays unusable that realm serves nothing itself.
fn claimed_elsewhere(
    state: &AppState,
    registry: &Registry,
    host: &Host,
    owner: RealmId,
) -> Option<String> {
    if registry.slugs.values().any(|e| &e.auth_host == host) {
        return Some("is an auth host".to_owned());
    }
    for e in registry.slugs.values().filter(|e| e.realm_id != owner) {
        match state.configs().get(&e.realm_id) {
            Ok(Some(c)) if c.gate_routes.iter().any(|r| &r.host == host) => {
                return Some(format!("is also claimed by realm {}", e.realm_id));
            }
            Ok(_) => {}
            Err(_) => {
                let last = state.configs().last_good_gate_hosts(&e.realm_id);
                if last.is_some_and(|hosts| hosts.contains(host)) {
                    return Some(format!(
                        "may be claimed by realm {}, whose configuration cannot be used and \
                         claimed it when it last loaded",
                        e.realm_id
                    ));
                }
            }
        }
    }
    None
}

/// The middleware on the nested `/__boxmunge/gate` router (`from_fn_with_state`).
pub async fn layer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(nonce) = req.extensions().get::<CspNonce>().cloned() else {
        let (parts, _) = req.into_parts();
        return wiring_bug(&state, &parts, "the CSP nonce");
    };
    // `Host::parse` refuses upper case and ports, so the lookup is exact.
    let host = single_host(req.headers())
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| Host::parse(s).ok());
    let Some(host) = host else {
        return page::error(StatusCode::NOT_FOUND, &nonce);
    };
    let ctx = match resolve(&state, &host, req.extensions().get::<RequestId>()).await {
        Ok(ctx) => ctx,
        Err(Unresolved::UnknownHost) => return page::error(StatusCode::NOT_FOUND, &nonce),
        Err(Unresolved::Unavailable) => {
            return page::error(StatusCode::SERVICE_UNAVAILABLE, &nonce)
        }
    };
    let slug = ctx.slug.clone();
    req.extensions_mut().insert(ctx);
    let mut resp = next.run(req).await;
    resp.extensions_mut().insert(LogRealm(slug));
    resp
}

impl FromRequestParts<AppState> for GateHostCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        parts
            .extensions
            .get::<GateHostCtx>()
            .cloned()
            .ok_or_else(|| wiring_bug(state, parts, "the gate host context"))
    }
}

#[cfg(test)]
#[path = "gate_host_tests.rs"]
mod tests;

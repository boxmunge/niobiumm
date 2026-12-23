//! `GET|POST /r/<realm>/userinfo` (contract §4.6). Only an `Authorization: Bearer`
//! header is read. The access token is verified, then one store read re-checks what the
//! token cannot know: it is not on the deny list, its user is active, its family is live and
//! this client's and this user's, its passkey still exists, and a session-bound token's
//! session is still the family's. `name` and `roles` are recomputed from the store and the
//! configuration. The route writes nothing, not even a session touch.
//!
//! Every failure is a `401` with the same challenge, a missing header included. The reason is
//! a static label in the `bearer_refused` log line; the token is never logged.
use super::bearer::{self, Expiry};
use super::token::claims::active_roles;
use super::token::{no_store_json, throttled, unavailable};
use crate::http::state::AppState;
use crate::mw::request_id::ClientIp;
use crate::mw::source_share::ShareTicket;
use crate::rate::{Decision, RateKey, USERINFO};
use crate::realm_ctx::RealmCtx;
use axum::extract::Path;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use nbm_store::families;
use nbm_store::members::{self, UserFacts, UserState};
use nbm_store::{deny, refresh, sessions, StoreError};
use nbm_types::{NbmError, RoleName};
use serde_json::{json, Value};

/// The route template, for log lines.
pub const ROUTE: &str = "/r/{realm}/userinfo";

/// The `401` for a token that is missing, malformed, not verifiable or no longer live: the
/// contract's challenge, never cached. The issuer is a validated `https` URL, so the header
/// always builds; if it ever does not, that broken invariant is logged and answered `503`.
#[must_use]
pub fn unauthorized(realm: &RealmCtx) -> Response {
    let challenge = format!(
        "Bearer realm=\"{}\", error=\"invalid_token\"",
        realm.config.realm.issuer
    );
    let Ok(v) = HeaderValue::try_from(challenge) else {
        let e = NbmError::new(
            nbm_types::ErrorCode::Internal,
            None,
            "the realm issuer is not a valid WWW-Authenticate value",
            "report this as a bug",
        );
        return unavailable(realm, ROUTE, &e);
    };
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::UNAUTHORIZED;
    resp.headers_mut().insert(WWW_AUTHENTICATE, v);
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Logs `bearer_refused` with the reason label (one line per realm and reason per minute),
/// then answers [`unauthorized`].
fn refused(realm: &RealmCtx, reason: &'static str) -> Response {
    bearer::log_refused(realm, ROUTE, reason);
    unauthorized(realm)
}

/// The token of the single `Authorization: Bearer <token>` header (the scheme is
/// case-insensitive, RFC 7235), or the reason it has none.
fn bearer_token(headers: &HeaderMap) -> Result<&str, &'static str> {
    let mut all = headers.get_all(AUTHORIZATION).iter();
    let (Some(v), None) = (all.next(), all.next()) else {
        return Err(if headers.contains_key(AUTHORIZATION) {
            "multiple_headers"
        } else {
            "no_header"
        });
    };
    let text = v.to_str().map_err(|_| "header_not_text")?;
    let (scheme, token) = text.split_once(' ').ok_or("not_bearer")?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err("not_bearer");
    }
    if token.is_empty() || token.contains(|c: char| c.is_ascii_whitespace()) {
        return Err("token_shape");
    }
    Ok(token)
}

/// What the live checks need from the verified token.
struct Ask {
    claims: bearer::AccessClaims,
    now: i64,
    epoch: Option<i64>,
    allowed: Vec<RoleName>,
    active: Vec<RoleName>,
}

/// The answer's live values.
struct Live {
    name: Option<String>,
    roles: Vec<RoleName>,
}

/// Whether the verified access token `c` is still live at `now`: not on the deny list, its
/// user active, its family live and this client's and this user's, its passkey present and, for
/// a session-bound token, its session still the family's. `Err(reason)` names the first rule
/// that fails. `/revoke` uses the same rules: only a live token goes on the deny list.
pub(super) fn live(
    tx: &rusqlite::Transaction,
    c: &bearer::AccessClaims,
    now: i64,
    epoch: Option<i64>,
) -> Result<Result<UserFacts, &'static str>, StoreError> {
    if deny::is_denied(tx, &c.jti, now)? {
        return Ok(Err("denied"));
    }
    let facts = match members::user_facts(tx, &c.sub)? {
        Some(f) if f.state == UserState::Active => f,
        _ => return Ok(Err("user_inactive")),
    };
    let Some(family) = refresh::live_family(tx, &c.gid, now, epoch)? else {
        return Ok(Err("family_not_live"));
    };
    if family.client_id != c.aud || family.user_id != c.sub {
        return Ok(Err("family_mismatch"));
    }
    // A family that names no credential row has none left to check: fail closed.
    let credential = match family.credential_row {
        Some(row) => refresh::credential_alive(tx, &c.sub, row)?,
        None => false,
    };
    if !credential {
        return Ok(Err("credential_removed"));
    }
    let bound = match (&c.sid, family.offline) {
        (Some(sid), false) => {
            sessions::live_by_sid(tx, sid, now, epoch)? == Some(family.session_hash)
        }
        (None, true) => true,
        _ => false,
    };
    if !bound {
        return Ok(Err("session_not_live"));
    }
    Ok(Ok(facts))
}

/// The one store read: the live re-checks, then the live name and roles. `Err(reason)` is a
/// refusal.
fn recheck(
    tx: &rusqlite::Transaction,
    ask: &Ask,
) -> Result<Result<Live, &'static str>, StoreError> {
    let c = &ask.claims;
    let facts = match live(tx, c, ask.now, ask.epoch)? {
        Ok(f) => f,
        Err(why) => return Ok(Err(why)),
    };
    let profile = c.scope.split(' ').any(|v| v == "profile");
    Ok(Ok(Live {
        name: profile.then_some(facts.display_name),
        roles: families::token_roles(tx, &c.sub, &ask.allowed, &ask.active)?,
    }))
}

async fn userinfo(
    axum::extract::State(state): axum::extract::State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    Extension(ticket): Extension<ShareTicket>,
    headers: HeaderMap,
) -> Response {
    let now = realm.clock.now();
    let key = RateKey::Ip(ip.rate_key());
    let decision = state
        .volume()
        .userinfo
        .allow(&realm.realm_id, &key, now, USERINFO);
    if let Decision::Throttled { retry_after } = decision {
        return throttled(retry_after);
    }
    let token = match bearer_token(&headers) {
        Ok(t) => t,
        Err(why) => return refused(&realm, why),
    };
    let claims = match bearer::verify_access(&realm, token, now, Expiry::Enforce) {
        Ok(c) => c,
        Err(bearer::Invalid(why)) => return refused(&realm, why),
    };
    // A valid access token moves the request to its client's share of front.
    if ticket.to_client(realm.realm_id, claims.aud).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    // The same configuration snapshot as `active_roles` below. `verify_access` found the
    // client in it, so its absence is a broken invariant: refused, never empty roles.
    let Some(client) = (realm.config.clients.iter()).find(|c| c.client_id == claims.aud) else {
        return refused(&realm, "client_unknown");
    };
    let allowed = client.allowed_roles.clone();
    let sub = claims.sub;
    let ask = Ask {
        claims,
        now,
        epoch: realm.restore_epoch,
        allowed,
        active: active_roles(&realm),
    };
    let live = match realm.store.read(move |tx| recheck(tx, &ask)).await {
        Ok(Ok(live)) => live,
        Ok(Err(why)) => return refused(&realm, why),
        Err(e) => return unavailable(&realm, ROUTE, &e),
    };
    let mut body = json!({"sub": sub, "roles": live.roles});
    if let (Some(name), Value::Object(m)) = (live.name, &mut body) {
        m.insert("name".to_owned(), Value::from(name));
    }
    no_store_json(StatusCode::OK, &body)
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/userinfo", get(userinfo).post(userinfo))
}

#[cfg(test)]
#[path = "userinfo_tests.rs"]
mod tests;

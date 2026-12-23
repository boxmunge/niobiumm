//! `POST /r/<realm>/enrol` (contract §4.10): an app's server creates a
//! single-use sign-up token bound to itself. Server-to-server: no `Origin` check and no form
//! token. The token is returned once; only its SHA-256 is stored, and it is never logged or
//! audited. No journal event is staged.
use super::token::client_auth::{self, presented_json};
use super::token::{invalid_client, no_store_json, unavailable};
use crate::audit_origin::Origin;
use crate::http::api_error::is_json;
use crate::http::state::AppState;
use crate::log::{rfc3339, Level, Line, Logger};
use crate::mw::body_limit::MAX_BODY;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::mw::source_share::ShareTicket;
use crate::rate;
use crate::realm_ctx::RealmCtx;
use axum::body::Body;
use axum::extract::{Path, Request};
use axum::http::header::{CONTENT_LENGTH, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::{Extension, Router};
use nbm_store::audit::{self, AuditEntry};
use nbm_store::enrolments::{self, NewEnrolment};
use nbm_store::invite_token::{new_invite_id, EnrolmentToken};
use nbm_store::{EnrolmentCfg, RealmConfig, RoleState, StoreError};
use nbm_types::{canonical_json, text_rule, ClientId, ErrorCode, NbmError, RealmId, RoleName};
use serde::Deserialize;
use serde_json::{json, Value};
use serde_path_to_error::Segment;
use std::ops::RangeInclusive;
use std::sync::Arc;

/// The route template, for log lines.
pub const ROUTE: &str = "/r/{realm}/enrol";

const TTL_DEFAULT: i64 = 900;
const TTL_RANGE: RangeInclusive<i64> = 300..=1_209_600;
/// The window `enrolments_per_client_per_10min` counts over, in seconds.
const WINDOW: i64 = 600;
/// `Retry-After` when the realm holds `live_enrolments_per_realm` live enrolments.
const REALM_FULL_RETRY: u64 = 60;

const NOT_JSON: &str = "The enrolment request must be an application/json body.";
const TOO_LARGE: &str = "The enrolment request is too large.";
const BAD_MEMBER: &str = "A member of the enrolment request is unknown or malformed.";
const BAD_ROLE: &str = "Each role must be one of this app's enrolment roles, and active.";
const NO_HINT: &str = "This app is not set up to send a name hint.";
const BAD_HINT: &str = "The name hint must be 1-64 characters with no control characters.";
const BAD_TTL: &str = "ttl_seconds must be between 300 and 1209600.";
const NOT_ENABLED: &str = "This app is not set up to create enrolments.";
const CLIENT_FULL: &str = "Too many enrolment requests. Try again after the Retry-After interval.";
const UNSHAPED: &str = "The identity service could not complete this request.";
const REALM_FULL: &str = "This realm holds too many open enrolments. Try again later.";
const SHARE_FULL: &str =
    "This app holds its share of the realm's open enrolments. Try again later.";

/// The body. No `Debug`: it holds the client secret.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrolBody {
    roles: Option<Vec<RoleName>>,
    name_hint: Option<String>,
    ttl_seconds: Option<i64>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// An `/enrol` error: `{error, error_description, field}`, never cached.
fn refuse(status: StatusCode, error: &str, description: &str, field: Option<String>) -> Response {
    no_store_json(
        status,
        &json!({"error": error, "error_description": description, "field": field}),
    )
}

/// `400 invalid_request` about the member at `field`.
fn bad(description: &str, field: Option<String>) -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        description,
        field,
    )
}

fn too_many(description: &str, retry_after: u64) -> Response {
    let mut resp = refuse(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        description,
        None,
    );
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after));
    resp
}

/// Adds `"field": null` to an `/enrol` error body that names none, so every refusal has the
/// same shape, the ones client authentication and the router layers write included. The
/// realm layer's `404` page is left alone. Every other error body here is a JSON object built
/// in memory (`recast` ran first); one that is not is a bug, logged and answered `500`.
pub(crate) async fn with_field(log: &Logger, resp: Response) -> Response {
    let status = resp.status();
    if status.as_u16() < 400 || status == StatusCode::NOT_FOUND {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let read = axum::body::to_bytes(body, MAX_BODY).await.ok();
    let Some(Value::Object(mut v)) = read.and_then(|b| serde_json::from_slice(&b).ok()) else {
        log.emit_coalesced(
            "enrol_refusal_unshaped",
            Line::new(
                Level::Error,
                "enrol_refusal_unshaped",
                "an /enrol error body was not a JSON object; report this as a bug",
            )
            .route(ROUTE),
        );
        return refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            UNSHAPED,
            None,
        );
    };
    v.entry("field").or_insert(Value::Null);
    parts.headers.remove(CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(canonical_json(&Value::Object(v))))
}

/// The longest unknown member name echoed back in `field`.
const MAX_ECHO: usize = 64;

/// RFC 6901: `~` is `~0` and `/` is `~1`.
fn escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The unknown member serde refused, from its message (``unknown field `k`, expected …``),
/// echoed only when it is a plain identifier of at most [`MAX_ECHO`] bytes: the body is read
/// before the client is authenticated.
fn unknown_member(message: &str) -> Option<String> {
    let rest = message.strip_prefix("unknown field `")?;
    // The name ends at the last "`, expected one of " (the list after it holds no such text),
    // so a name that itself contains one is read whole, and then refused as not plain.
    let (key, _) = rest.rsplit_once("`, expected one of ")?;
    let plain = !key.is_empty()
        && key.len() <= MAX_ECHO
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    plain.then(|| format!("/{key}"))
}

/// The pointer to the member a parse error is about, or `None` when it is about the body as
/// a whole (not JSON, not an object, trailing data).
fn pointer(err: &serde_path_to_error::Error<serde_json::Error>) -> Option<String> {
    let message = err.inner().to_string();
    if message.starts_with("unknown field") {
        return unknown_member(&message);
    }
    let mut out = String::new();
    for seg in err.path().iter() {
        match seg {
            Segment::Map { key } => out.push_str(&format!("/{}", escape(key))),
            Segment::Seq { index } => out.push_str(&format!("/{index}")),
            Segment::Enum { .. } | Segment::Unknown => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

async fn read(req: Request) -> Result<(HeaderMap, EnrolBody), Response> {
    let (parts, body) = req.into_parts();
    if !is_json(&parts.headers) {
        return Err(bad(NOT_JSON, None));
    }
    let bytes = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| bad(TOO_LARGE, None))?;
    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let v = serde_path_to_error::deserialize(&mut de).map_err(|e| bad(BAD_MEMBER, pointer(&e)))?;
    de.end().map_err(|_| bad(BAD_MEMBER, None))?;
    Ok((parts.headers, v))
}

/// The roles asked for (default: all of `enrolment.roles`), each in `enrolment.roles` and
/// active, the default included; sorted, without repeats.
fn roles(
    realm: &RealmCtx,
    cfg: &EnrolmentCfg,
    asked: Option<Vec<RoleName>>,
) -> Result<Vec<RoleName>, Response> {
    let explicit = asked.is_some();
    let mut roles = asked.unwrap_or_else(|| cfg.roles.clone());
    for (i, r) in roles.iter().enumerate() {
        let active =
            (realm.config.roles.iter()).any(|e| &e.name == r && e.state == RoleState::Active);
        if !active || !cfg.roles.contains(r) {
            // The default names no entry: it is the member as a whole that cannot be met.
            let field = if explicit {
                format!("/roles/{i}")
            } else {
                "/roles".to_owned()
            };
            return Err(bad(BAD_ROLE, Some(field)));
        }
    }
    roles.sort();
    roles.dedup();
    Ok(roles)
}

fn name_hint(cfg: &EnrolmentCfg, hint: Option<String>) -> Result<Option<String>, Response> {
    let field = || Some("/name_hint".to_owned());
    match hint {
        None => Ok(None),
        Some(_) if !cfg.name_hint => Err(bad(NO_HINT, field())),
        Some(h) => text_rule(&h, 1, 64, "/name_hint")
            .map(Some)
            .map_err(|_| bad(BAD_HINT, field())),
    }
}

/// Why the write transaction created nothing.
enum Full {
    /// `enrolments_per_client_per_10min`; retry after this many seconds.
    Client(u64),
    /// The client's share of `live_enrolments_per_realm`.
    Share,
    /// `live_enrolments_per_realm`.
    Realm,
}

/// One client's share of the realm's live enrolments: the cap split evenly between the
/// `enrolling` clients, rounded up, so no client can fill the cap for the others.
fn share(live: u64, enrolling: usize) -> u64 {
    let clients = u64::try_from(enrolling).unwrap_or(u64::MAX).max(1);
    live.div_ceil(clients)
}

async fn create(
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    ticket: &ShareTicket,
    req: Request,
) -> Result<Response, Response> {
    let (headers, body) = read(req).await?;
    let p = presented_json(
        &headers,
        body.client_id.as_deref(),
        body.client_secret.as_deref(),
    )
    .map_err(|_| invalid_client(realm, ROUTE))?;
    let client = client_auth::authenticate(realm, ip, ROUTE, &p).await?;
    client_auth::to_client_share(realm, ticket, &p).await?;
    let Some(cfg) = &client.enrolment else {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "unauthorized_client",
            NOT_ENABLED,
            None,
        ));
    };
    let roles = roles(realm, cfg, body.roles)?;
    let name_hint = name_hint(cfg, body.name_hint)?;
    let ttl = body.ttl_seconds.unwrap_or(TTL_DEFAULT);
    if !TTL_RANGE.contains(&ttl) {
        return Err(bad(BAD_TTL, Some("/ttl_seconds".to_owned())));
    }

    let fail = |e| unavailable(realm, ROUTE, &e);
    let now = realm.clock.now();
    let expires_at = now.saturating_add(ttl);
    let expires_text = rfc3339(expires_at).ok_or_else(|| {
        fail(nbm_types::NbmError::new(
            nbm_types::ErrorCode::Internal,
            None,
            "the clock is outside the years 1970 to 9999",
            "check the host clock",
        ))
    })?;
    let (token, token_hash) = EnrolmentToken::generate().map_err(fail)?;
    let invite_id = new_invite_id().map_err(fail)?;
    let names: Vec<&str> = roles.iter().map(RoleName::as_str).collect();
    let entry: AuditEntry = Origin::new(realm, ip, rid).client_entry(
        client.client_id,
        "enrolment.created",
        invite_id.to_string(),
        json!({ "roles": names }),
    );
    let row = NewEnrolment {
        invite_id,
        token_hash,
        client_id: client.client_id,
        roles,
        name_hint,
        created_at: now,
        expires_at,
    };
    let limits = realm.config.realm.effective_limits();
    // Only enrolments whose client still has `enrolment` configured count against the cap.
    let enrolling: Vec<ClientId> = realm
        .config
        .clients
        .iter()
        .filter(|c| c.enrolment.is_some())
        .map(|c| c.client_id)
        .collect();
    let (per_client, live) = (
        u64::from(limits.enrolments_per_client_per_10min),
        u64::from(limits.live_enrolments_per_realm),
    );
    let own_share = share(live, enrolling.len());
    // The client, its secret and its enrolment roles were checked against this revision.
    let decided = Arc::clone(&realm.config);
    let (config_path, realm_id) = (realm.store.config_path(), realm.realm_id);
    let written = realm
        .store
        .write(move |tx| {
            still_allowed(
                tx,
                &decided,
                &config_path,
                &realm_id,
                row.client_id,
                &row.roles,
            )?;
            // The 600 seconds ending now: an enrolment made at `t` counts until `t + 599`,
            // so `Retry-After: oldest + 600 - now` is exactly when the oldest leaves.
            let since = now.saturating_sub(WINDOW).saturating_add(1);
            let (n, oldest) = enrolments::created_since(tx, &row.client_id, since)?;
            if n >= per_client {
                // `oldest` is set whenever `n` is not zero.
                let left = oldest.map_or(WINDOW, |o| o.saturating_add(WINDOW).saturating_sub(now));
                return Ok(Err(Full::Client(u64::try_from(left).unwrap_or(0).max(1))));
            }
            if enrolments::live_count(tx, now, &[row.client_id])? >= own_share {
                return Ok(Err(Full::Share));
            }
            if enrolments::live_count(tx, now, &enrolling)? >= live {
                return Ok(Err(Full::Realm));
            }
            enrolments::insert(tx, &row)?;
            audit::append(tx, &entry)?;
            Ok(Ok(()))
        })
        .await
        .map_err(fail)?;
    match written {
        Ok(()) => Ok(no_store_json(
            StatusCode::CREATED,
            &json!({"enrolment": token.as_str(), "expires_at": expires_text}),
        )),
        Err(Full::Client(retry)) => {
            rate::throttled_by(realm, Some("enrolments_per_client_per_10min"));
            Err(too_many(CLIENT_FULL, retry))
        }
        Err(Full::Share) => {
            rate::throttled_by(realm, Some("live_enrolments_per_realm"));
            realm.logger.emit_coalesced(
                &format!(
                    "enrolment_share_full {} {}",
                    realm.realm_id, client.client_id
                ),
                Line::new(
                    Level::Warn,
                    "enrolment_share_full",
                    format!(
                        "client {} holds its share of live_enrolments_per_realm ({own_share})",
                        client.client_id
                    ),
                )
                .route(ROUTE)
                .realm(&realm.slug),
            );
            Err(too_many(SHARE_FULL, REALM_FULL_RETRY))
        }
        Err(Full::Realm) => {
            rate::throttled_by(realm, Some("live_enrolments_per_realm"));
            Err(too_many(REALM_FULL, REALM_FULL_RETRY))
        }
    }
}

/// Inside the transaction: what the enrolment was decided from still holds under the
/// configuration the store has committed. When `admin` committed another revision meanwhile,
/// it is judged again, once, against that configuration (read from its file, which must be
/// that revision): the client entry (its secrets and enrolment settings) and each role the
/// enrolment names (still active, and the same role) must be unchanged. A change elsewhere in
/// the configuration (the brand, another client) lets it through.
///
/// # Errors
/// `Refused` (`realm_not_ready`, retry) when it no longer holds or the file is not the store's
/// revision yet; a store failure.
fn still_allowed(
    tx: &rusqlite::Transaction,
    decided: &RealmConfig,
    config_path: &std::path::Path,
    realm_id: &RealmId,
    client_id: ClientId,
    roles: &[RoleName],
) -> Result<(), StoreError> {
    let current = nbm_store::config_copy::revision(tx)?;
    if current == decided.realm.revision {
        return Ok(());
    }
    let retry = |why: String| {
        StoreError::Refused(NbmError::new(
            ErrorCode::RealmNotReady,
            None,
            format!("realm {realm_id}: {why}"),
            "Retry the request.",
        ))
    };
    let now = nbm_store::read_config(config_path, realm_id).map_err(|e| {
        retry(format!(
            "its configuration revision {current} can't be read yet: {}",
            e.message
        ))
    })?;
    if now.realm.revision != current {
        return Err(retry(format!(
            "its configuration file is at revision {}, the store at {current}",
            now.realm.revision
        )));
    }
    let client = |cfg: &RealmConfig| {
        cfg.clients
            .iter()
            .find(|c| c.client_id == client_id)
            .cloned()
    };
    let role =
        |cfg: &RealmConfig, name: &RoleName| cfg.roles.iter().find(|r| r.name == *name).cloned();
    let same_roles = roles.iter().all(|name| {
        let after = role(&now, name);
        after == role(decided, name) && after.is_some_and(|r| r.state == RoleState::Active)
    });
    if client(&now) != client(decided) || !same_roles {
        return Err(retry(format!(
            "the client or its enrolment roles changed in configuration revision {current} while this request was in flight"
        )));
    }
    Ok(())
}

async fn enrol(
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    rid: RequestId,
    Extension(ticket): Extension<ShareTicket>,
    req: Request,
) -> Response {
    match create(&realm, &ip, &rid, &ticket, req).await {
        Ok(r) | Err(r) => r,
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/enrol", post(enrol))
}

#[cfg(test)]
#[path = "enrol_tests.rs"]
mod tests;

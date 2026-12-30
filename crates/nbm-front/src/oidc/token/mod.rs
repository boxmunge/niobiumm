//! `POST /r/<realm>/token` (contract §4.4): the form body, client authentication and the
//! RFC 6749 §5.2 error shape. Server-to-server: no `Origin` check and no form token.
pub mod claims;
pub mod client_auth;
pub mod grant;
pub mod mint;
pub mod refresh;
pub(crate) mod refresh_token;

use crate::http::state::AppState;
use crate::log::{Level, Line, Logger};
use crate::mw::body_limit::MAX_BODY;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::mw::source_share::ShareTicket;
use crate::realm_ctx::RealmCtx;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::post;
use axum::{Extension, Router};
use nbm_types::{canonical_json, NbmError};
use percent_encoding::percent_decode;
use std::collections::BTreeMap;

/// The route template, for log lines.
pub const ROUTE: &str = "/r/{realm}/token";

const NOT_FORM: &str = "The token request must be an application/x-www-form-urlencoded body.";
const MALFORMED: &str = "The token request is malformed: a parameter is repeated or not UTF-8.";
const NO_GRANT_TYPE: &str = "The token request has no grant_type.";
const UNSUPPORTED_GRANT: &str = "This grant_type is not supported.";
const BAD_CLIENT: &str = "Client authentication failed.";
const THROTTLED: &str = "Too many token requests. Try again after the Retry-After interval.";
const UNAVAILABLE: &str = "The identity service could not complete this request. Try again.";
const TOO_LARGE: &str = "The request is too large.";
const POST_ONLY: &str = "This endpoint accepts only POST.";
const GET_OR_POST: &str = "This endpoint accepts only GET and POST.";
const REFUSED: &str = "The request was refused.";
const REMOVAL_PENDING: &str = "The member's access, or this app's refresh tokens, are being \
                               removed by the realm's administrator.";

/// `invalid_grant` for a grant whose member's access, or whose app client's refresh families,
/// admin is removing ([`crate::admin_busy::ending`]).
fn removal_pending() -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", REMOVAL_PENDING)
}

/// Response extension: the body is already in the RFC 6749 shape.
#[derive(Clone, Copy)]
pub struct OAuthShaped;

/// The routes `shape_refusals` recasts errors for.
enum Shaped {
    Token,
    Enrol,
    Userinfo,
    Other,
}

/// Router layer, outside the body cap: a `/r/<realm>/token`, `/revoke`, `/enrol` or `/userinfo` error the
/// endpoint did not write (the body cap's `413`, the `405` fallback, an extractor rejection
/// page) is re-cast as an RFC 6749 §5.2 body with the same status, `Retry-After` and `Allow`.
/// Every `/enrol` error also carries `field`.
pub async fn shape_refusals(State(log): State<Logger>, req: Request, next: Next) -> Response {
    let tail = (req.uri().path().strip_prefix("/r/")).and_then(|rest| rest.split_once('/'));
    let route = match tail {
        Some((_, "enrol")) => Shaped::Enrol,
        Some((_, "token" | "revoke")) => Shaped::Token,
        Some((_, "userinfo")) => Shaped::Userinfo,
        _ => Shaped::Other,
    };
    let resp = next.run(req).await;
    match route {
        Shaped::Enrol => super::enrol::with_field(&log, recast(resp, POST_ONLY)).await,
        Shaped::Token => recast(resp, POST_ONLY),
        // Its `401` is the bearer challenge, which is already the contract's shape.
        Shaped::Userinfo if resp.status() == StatusCode::UNAUTHORIZED => resp,
        Shaped::Userinfo => recast(resp, GET_OR_POST),
        Shaped::Other => resp,
    }
}

fn recast(resp: Response, method_text: &'static str) -> Response {
    let status = resp.status();
    // The route itself never answers `404`: one is the realm layer's (a wrong `Host` or an
    // unknown realm) and keeps its page. The body cap's `413` runs ahead of that layer, so
    // admission cannot be the test.
    if status == StatusCode::NOT_FOUND
        || status.as_u16() < 400
        || resp.extensions().get::<OAuthShaped>().is_some()
    {
        return resp;
    }
    let mut out = match status {
        StatusCode::PAYLOAD_TOO_LARGE => oauth_error(status, "invalid_request", TOO_LARGE),
        StatusCode::METHOD_NOT_ALLOWED => oauth_error(status, "invalid_request", method_text),
        s if s.is_server_error() => oauth_error(s, "temporarily_unavailable", UNAVAILABLE),
        s => oauth_error(s, "invalid_request", REFUSED),
    };
    let (parts, _) = resp.into_parts();
    for name in [RETRY_AFTER, ALLOW] {
        if let Some(v) = parts.headers.get(&name) {
            out.headers_mut().insert(name, v.clone());
        }
    }
    // The route template and realm the access line reads.
    out.extensions_mut().extend(parts.extensions);
    out
}

/// An RFC 6749 §5.2 error: `{"error", "error_description"}`, never cached.
#[must_use]
pub fn oauth_error(status: StatusCode, error: &'static str, description: &'static str) -> Response {
    no_store_json(
        status,
        &serde_json::json!({"error": error, "error_description": description}),
    )
}

/// A canonical JSON body with `no-store` and `Pragma: no-cache` (RFC 6749 §5.1).
#[must_use]
pub fn no_store_json(status: StatusCode, v: &serde_json::Value) -> Response {
    let mut resp = Response::new(Body::from(canonical_json(v)));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    resp.extensions_mut().insert(OAuthShaped);
    resp
}

/// `400 invalid_request`.
#[must_use]
pub fn invalid_request(description: &'static str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_request", description)
}

/// `401 invalid_client` with `WWW-Authenticate: Basic realm="<issuer>"`. The issuer is a
/// validated `https` URL, so the header always builds; if it ever does not, that broken
/// invariant is logged and answered `503`.
#[must_use]
pub fn invalid_client(realm: &RealmCtx, route: &'static str) -> Response {
    let challenge = format!("Basic realm=\"{}\"", realm.config.realm.issuer);
    match HeaderValue::try_from(challenge) {
        Ok(v) => {
            let mut resp = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", BAD_CLIENT);
            resp.headers_mut().insert(WWW_AUTHENTICATE, v);
            resp
        }
        Err(_) => unavailable(
            realm,
            route,
            &NbmError::new(
                nbm_types::ErrorCode::Internal,
                None,
                "the realm issuer is not a valid WWW-Authenticate value",
                "report this as a bug",
            ),
        ),
    }
}

/// `429` with `Retry-After`.
#[must_use]
pub fn throttled(retry_after: u64) -> Response {
    let mut resp = oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        THROTTLED,
    );
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after));
    resp
}

/// `503 temporarily_unavailable`: the store failed. Logs the error's code and message only.
#[must_use]
pub fn unavailable(realm: &RealmCtx, route: &'static str, e: &NbmError) -> Response {
    realm.logger.emit_coalesced(
        &format!("token_unavailable {}", realm.realm_id),
        Line::new(
            Level::Error,
            "token_unavailable",
            format!(
                "a back-channel request could not be served: {}: {}",
                e.code.as_str(),
                e.message
            ),
        )
        .route(route)
        .realm(&realm.slug),
    );
    oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        UNAVAILABLE,
    )
}

/// A decoded `application/x-www-form-urlencoded` body in which no name repeats.
#[derive(Default)]
pub struct Form(BTreeMap<String, String>);

impl Form {
    /// Parses `body`: `+` is a space, then percent-decoding; names and values must be UTF-8.
    ///
    /// # Errors
    /// `MALFORMED` when a name repeats or a name or value is not UTF-8.
    pub(crate) fn parse(body: &[u8]) -> Result<Self, &'static str> {
        let decode = |raw: &[u8]| {
            let plus: Vec<u8> = raw
                .iter()
                .map(|&b| if b == b'+' { b' ' } else { b })
                .collect();
            String::from_utf8(percent_decode(&plus).collect()).map_err(|_| MALFORMED)
        };
        let mut map = BTreeMap::new();
        for pair in body.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
            let mut halves = pair.splitn(2, |&b| b == b'=');
            let name = decode(halves.next().unwrap_or_default())?;
            let value = decode(halves.next().unwrap_or_default())?;
            if map.insert(name, value).is_some() {
                return Err(MALFORMED);
            }
        }
        Ok(Self(map))
    }

    /// The parameter's value; a parameter sent with an empty value counts as omitted
    /// (RFC 6749 §3.2).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }
}

/// Whether the single `Content-Type` is `application/x-www-form-urlencoded`, parameters
/// (such as `charset`) aside.
fn is_form(headers: &HeaderMap) -> bool {
    let mut all = headers.get_all(CONTENT_TYPE).iter();
    match (all.next(), all.next()) {
        (Some(v), None) => v.to_str().is_ok_and(|s| {
            s.split(';').next().is_some_and(|m| {
                m.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        }),
        _ => false,
    }
}

/// The request's headers and form.
///
/// # Errors
/// `invalid_request` for another content type, an unreadable body or a malformed form.
pub async fn read_form(req: Request) -> Result<(HeaderMap, Form), Response> {
    let (parts, body) = req.into_parts();
    if !is_form(&parts.headers) {
        return Err(invalid_request(NOT_FORM));
    }
    let bytes = axum::body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| invalid_request(TOO_LARGE))?;
    let form = Form::parse(&bytes).map_err(invalid_request)?;
    Ok((parts.headers, form))
}

/// The form and the presented credentials, past the cheap throttles; the secret is only
/// compared in memory, so a throttled request burns nothing (a code included). A request
/// whose secret verifies moves to its client's share of front ([`client_auth::to_client_share`]).
///
/// # Errors
/// The `invalid_request`, `invalid_client`, `429` or `503` response.
pub async fn throttled_form(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    ticket: &ShareTicket,
    req: Request,
) -> Result<(Form, client_auth::Presented), Response> {
    let (headers, form) = read_form(req).await?;
    let presented =
        client_auth::presented(&headers, &form).map_err(|_| invalid_client(realm, ROUTE))?;
    client_auth::throttle(state, realm, ip, ROUTE, &presented).await?;
    client_auth::to_client_share(realm, ticket, &presented).await?;
    Ok((form, presented))
}

async fn token(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    rid: RequestId,
    Extension(ticket): Extension<ShareTicket>,
    req: Request,
) -> Response {
    let (form, p) = or_return!(
        throttled_form(&state, &realm, &ip, &ticket, req).await,
        |resp| resp
    );
    let grant_type = form.get("grant_type");
    match grant_type {
        // Consumes the code before it checks the secret (spec §7).
        Some("authorization_code") => return grant::exchange(&state, &realm, &ip, &p, &form).await,
        // Checks the secret before it looks at the token.
        Some("refresh_token") => {
            return refresh::exchange(&state, &realm, &ip, &rid, &p, &form).await
        }
        _ => {}
    }
    if let Err(resp) = client_auth::verify(&realm, &ip, ROUTE, &p).await {
        return resp;
    }
    match grant_type {
        None => invalid_request(NO_GRANT_TYPE),
        Some(_) => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            UNSUPPORTED_GRANT,
        ),
    }
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/token", post(token))
}

#[cfg(test)]
#[path = "refusals_tests.rs"]
mod refusals_tests;

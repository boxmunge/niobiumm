//! Client authentication for the back channel (contract §4.4): `client_secret_basic` xor
//! `client_secret_post`, the failure buckets, and a constant-time check of the secret against
//! the current hash and, within its grace, the previous one. A failure writes no audit row:
//! it is logged by registry id and counted.
use super::{invalid_client, throttled, unavailable};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::ClientIp;
use crate::mw::source_share::ShareTicket;
use crate::rate::{self, Decision, FailureBucket, RateKey, TOKEN_PER_CLIENT};
use crate::realm_ctx::RealmCtx;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use nbm_store::{ClientEntry, ClientKind};
use nbm_types::{ClientId, Sha256Hex};
use percent_encoding::percent_decode;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const SECRET_PREFIX: &str = "nbmcs_";
/// 256 bits as unpadded base64url.
const SECRET_BODY_LEN: usize = 43;

/// The credentials a request presented, before they are checked.
pub struct Presented {
    pub client_id: ClientId,
    pub secret: String,
}

impl std::fmt::Debug for Presented {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Presented")
            .field("client_id", &self.client_id)
            .field("secret", &"..")
            .finish()
    }
}

/// The request did not present exactly one usable set of client credentials. The caller
/// answers `invalid_client` in its endpoint's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthError;

/// `application/x-www-form-urlencoded` decoding of one half of the Basic credentials
/// (RFC 6749 §2.3.1).
fn form_decode(raw: &str) -> Result<String, AuthError> {
    let plus = raw.replace('+', " ");
    String::from_utf8(percent_decode(plus.as_bytes()).collect()).map_err(|_| AuthError)
}

/// The Basic credentials: `None` without an `Authorization` header; an error when it is
/// repeated, not Basic, not base64 of UTF-8, or has no colon. Any other scheme (a proxy-added
/// `Bearer`, say) refuses the request even when the body carries valid post credentials:
/// a second, unexplained credential is ambiguous, so it fails closed.
fn basic(headers: &HeaderMap) -> Result<Option<(String, String)>, AuthError> {
    let mut all = headers.get_all(AUTHORIZATION).iter();
    let value = match (all.next(), all.next()) {
        (None, _) => return Ok(None),
        (Some(v), None) => v.to_str().map_err(|_| AuthError)?,
        (Some(_), Some(_)) => return Err(AuthError),
    };
    let (scheme, encoded) = value.split_once(' ').ok_or(AuthError)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(AuthError);
    }
    let decoded = STANDARD.decode(encoded.trim()).map_err(|_| AuthError)?;
    let text = String::from_utf8(decoded).map_err(|_| AuthError)?;
    let (user, pass) = text.split_once(':').ok_or(AuthError)?;
    Ok(Some((form_decode(user)?, form_decode(pass)?)))
}

/// Exactly one method, a parseable client id and a non-empty secret. A body `client_id`
/// alongside Basic is accepted only when it equals the Basic user.
fn choose(
    headers: &HeaderMap,
    body_id: Option<&str>,
    body_secret: Option<&str>,
) -> Result<Presented, AuthError> {
    let nonempty = |v: Option<&str>| v.filter(|s| !s.is_empty()).map(str::to_owned);
    let (id, secret) = match (basic(headers)?, nonempty(body_secret)) {
        (Some(_), Some(_)) | (None, None) => return Err(AuthError),
        (Some((user, pass)), None) => {
            if body_id.is_some_and(|b| !b.is_empty() && b != user) {
                return Err(AuthError);
            }
            (user, pass)
        }
        (None, Some(pass)) => (nonempty(body_id).ok_or(AuthError)?, pass),
    };
    if secret.is_empty() {
        return Err(AuthError);
    }
    let client_id = ClientId::parse(&id).map_err(|_| AuthError)?;
    Ok(Presented { client_id, secret })
}

/// The credentials of a `/token` (or `/revoke`) form request.
///
/// # Errors
/// [`AuthError`] for both methods, neither, an empty secret, a malformed Basic header, an
/// unparseable client id, or a form `client_id` that differs from the Basic user.
pub fn presented(headers: &HeaderMap, form: &super::Form) -> Result<Presented, AuthError> {
    choose(headers, form.get("client_id"), form.get("client_secret"))
}

/// The credentials of a JSON request (`/enrol`), whose body carries the post-method members.
///
/// # Errors
/// As [`presented`].
pub fn presented_json(
    headers: &HeaderMap,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> Result<Presented, AuthError> {
    choose(headers, client_id, client_secret)
}

/// Whether `p` names a client registered in the realm. Only those get per-client counters,
/// so fabricated ids cannot fill the failure table or the volume map; an
/// unknown id counts against the per-IP bucket alone.
fn registered(realm: &RealmCtx, p: &Presented) -> bool {
    realm
        .config
        .clients
        .iter()
        .any(|c| c.client_id == p.client_id)
}

fn keys(realm: &RealmCtx, ip: &ClientIp, p: &Presented) -> Vec<(FailureBucket, RateKey)> {
    let mut keys = vec![(FailureBucket::ClientAuthIp, RateKey::Ip(ip.rate_key()))];
    if registered(realm, p) {
        keys.push((
            FailureBucket::ClientAuthClient,
            RateKey::Client(p.client_id),
        ));
    }
    keys
}

/// Step 1: the failure buckets. They refuse only a request whose secret does not verify (the
/// in-memory check, no store access): failures caused by others, whether they share the
/// caller's address or name its client, never lock out a caller holding the right secret.
/// A success writes nothing, so the buckets still bound the failures, and the store writes,
/// counted against one address or one client.
async fn check_buckets(
    realm: &RealmCtx,
    ip: &ClientIp,
    route: &'static str,
    p: &Presented,
) -> Result<(), Response> {
    if check(realm, p).is_ok() {
        return Ok(());
    }
    for (bucket, key) in &keys(realm, ip, p) {
        match rate::check_failure(realm, *bucket, key).await {
            Ok(Decision::Allowed) => {}
            Ok(Decision::Throttled { retry_after }) => return Err(throttled(retry_after)),
            Err(e) => return Err(unavailable(realm, route, &e)),
        }
    }
    Ok(())
}

/// Steps 1–2 at `/token` and `/revoke`, the cheap checks: the failure buckets, then a
/// registered client's request volume (one count for both routes). The volume counts only
/// requests whose secret verifies, so requests naming a client without its secret never use
/// up what the client itself may send. The secret is only compared in memory here.
///
/// # Errors
/// `429` with `Retry-After`; `503` when the store fails.
pub async fn throttle(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    route: &'static str,
    p: &Presented,
) -> Result<(), Response> {
    check_buckets(realm, ip, route, p).await?;
    if check(realm, p).is_err() {
        return Ok(());
    }
    let key = RateKey::Client(p.client_id);
    match state.volume().token_per_client.allow(
        &realm.realm_id,
        &key,
        realm.clock.now(),
        TOKEN_PER_CLIENT,
    ) {
        Decision::Allowed => Ok(()),
        Decision::Throttled { retry_after } => Err(throttled(retry_after)),
    }
}

/// Moves a request whose secret verifies (compared in memory only) to its client's share of
/// front, so apps behind one address are not held to one address's share. A request whose
/// secret does not verify stays in its address's share. Call before anything is changed.
///
/// # Errors
/// A `503`, which the share layer answers in its own words, when the client's share is full.
pub async fn to_client_share(
    realm: &RealmCtx,
    ticket: &ShareTicket,
    p: &Presented,
) -> Result<(), Response> {
    if check(realm, p).is_err() {
        return Ok(());
    }
    ticket
        .to_client(realm.realm_id, p.client_id)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

/// Why the presented credentials did not authenticate.
enum Failure<'a> {
    Unknown,
    Refused(&'a ClientEntry),
    Invalidated(&'a ClientEntry),
}

fn hash_matches(stored: &Sha256Hex, presented: &Sha256Hex) -> bool {
    bool::from(
        stored
            .as_str()
            .as_bytes()
            .ct_eq(presented.as_str().as_bytes()),
    )
}

fn shaped(secret: &str) -> bool {
    secret.strip_prefix(SECRET_PREFIX).is_some_and(|b| {
        b.len() == SECRET_BODY_LEN && URL_SAFE_NO_PAD.decode(b).is_ok_and(|d| d.len() == 32)
    })
}

/// The registered app client `p` names, if its secret is current or still in its grace.
fn check<'a>(realm: &'a RealmCtx, p: &Presented) -> Result<&'a ClientEntry, Failure<'a>> {
    let client = realm
        .config
        .clients
        .iter()
        .find(|c| c.client_id == p.client_id)
        .ok_or(Failure::Unknown)?;
    // A client without redirect URIs is gate-only and authenticates nowhere, whatever
    // secret its configuration may still hold.
    if client.kind == ClientKind::Gate || client.redirect_uris.is_empty() {
        return Err(Failure::Refused(client));
    }
    if client.secrets_invalidated {
        return Err(Failure::Invalidated(client));
    }
    let current = client
        .secret_hash
        .as_ref()
        .ok_or(Failure::Refused(client))?;
    if !shaped(&p.secret) {
        return Err(Failure::Refused(client));
    }
    let digest: [u8; 32] = Sha256::digest(p.secret.as_bytes()).into();
    let given = Sha256Hex::from_bytes(&digest);
    let now = u64::try_from(realm.clock.now()).ok();
    let in_grace = client
        .prev_valid_until
        .zip(now)
        .is_some_and(|(until, now)| now < until);
    // Both comparisons always run, so the timing does not say which hash matched.
    let cur = hash_matches(current, &given);
    let prev = client
        .prev_secret_hash
        .as_ref()
        .is_some_and(|h| hash_matches(h, &given));
    if cur || (prev && in_grace) {
        Ok(client)
    } else {
        Err(Failure::Refused(client))
    }
}

/// Logs the failure (registry ids and the route template only, never the secret) and counts
/// it in both buckets.
async fn fail(
    realm: &RealmCtx,
    ip: &ClientIp,
    route: &'static str,
    p: &Presented,
    why: &Failure<'_>,
) -> Response {
    let who = match why {
        Failure::Unknown => "an unknown client".to_owned(),
        Failure::Refused(c) | Failure::Invalidated(c) => format!("client {}", c.client_id),
    };
    if let Failure::Invalidated(c) = why {
        realm.logger.emit_coalesced(
            &format!(
                "client_secrets_invalidated {} {}",
                realm.realm_id, c.client_id
            ),
            Line::new(
                Level::Error,
                "client_secrets_invalidated",
                format!(
                    "client {} cannot authenticate: its secrets were invalidated by a restore. \
                     Rotate this client's secret with client.rotate.",
                    c.client_id
                ),
            )
            .route(route)
            .realm(&realm.slug),
        );
    }
    realm.logger.emit_coalesced(
        &format!("client_auth_failed {} {who}", realm.realm_id),
        Line::new(
            Level::Warn,
            "client_auth_failed",
            format!("client authentication failed for {who}"),
        )
        .route(route)
        .realm(&realm.slug),
    );
    for (bucket, key) in &keys(realm, ip, p) {
        if let Err(e) = rate::record_failure(realm, *bucket, key).await {
            return unavailable(realm, route, &e);
        }
    }
    invalid_client(realm, route)
}

/// Step 3, the credential work: the client must be a registered app client whose secret
/// matches. Call only after [`throttle`].
///
/// # Errors
/// `invalid_client` (counted and logged), or `503` when the store fails.
pub async fn verify<'a>(
    realm: &'a RealmCtx,
    ip: &ClientIp,
    route: &'static str,
    p: &Presented,
) -> Result<&'a ClientEntry, Response> {
    match check(realm, p) {
        Ok(c) => Ok(c),
        Err(why) => Err(fail(realm, ip, route, p, &why).await),
    }
}

/// The failure buckets of [`throttle`], then [`verify`], for `/enrol`: its calls never count
/// towards the request volume of `/token` and `/revoke`; it bounds its own successes with the
/// realm's `enrolments_per_client_per_10min`.
///
/// # Errors
/// As those two.
pub async fn authenticate<'a>(
    realm: &'a RealmCtx,
    ip: &ClientIp,
    route: &'static str,
    p: &Presented,
) -> Result<&'a ClientEntry, Response> {
    check_buckets(realm, ip, route, p).await?;
    verify(realm, ip, route, p).await
}

#[cfg(test)]
#[path = "client_auth_tests.rs"]
mod tests;

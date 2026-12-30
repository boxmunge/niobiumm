//! `grant_type=authorization_code` (contract §4.4, spec §7 "Code exchange"). The code is
//! consumed in its own committed transaction before anything else, so it is single-use even
//! when the request fails. Then the client's secret, the client, `redirect_uri` and PKCE, and
//! in a second transaction the session re-check, the refresh family and its first token.
//! Signing happens after that commit; a signer failure revokes the family
//! `not_delivered` and answers `503`.
use super::claims::{self, TOKEN_TTL};
use super::client_auth::{self, Presented};
use super::mint::{self, Minted};
use super::refresh_token;
use super::{invalid_request, no_store_json, oauth_error, unavailable, Form, ROUTE};
use crate::ceremony::engine::random_ulid;
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::ClientIp;
use crate::realm_ctx::RealmCtx;
use axum::http::StatusCode;
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::families::{self, NewFamily};
use nbm_store::{codes, members, sessions, StoreError};
use nbm_types::{ClientId, NbmError, RoleName, Ulid};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CODE_PREFIX: &str = "nbmac_";
/// 256 bits as unpadded base64url.
const BODY_LEN: usize = 43;
const MISSING: &str = "An authorization_code grant needs code, redirect_uri and code_verifier.";
const BAD_GRANT: &str = "The authorization code is invalid, expired or already used, or does \
                         not match this client, redirect_uri or code_verifier.";

fn invalid_grant() -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", BAD_GRANT)
}

pub(super) fn broken(message: String) -> NbmError {
    NbmError::internal(message, "report this as a bug")
}

fn b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// The stored hash `text` would have as a `prefix` secret; `None` for text not shaped
/// `prefix` + 43 base64url characters, which can name none.
fn shaped_hash(prefix: &str, text: &str) -> Option<[u8; 32]> {
    let body = text.strip_prefix(prefix)?;
    (body.len() == BODY_LEN && body.bytes().all(b64url))
        .then(|| Sha256::digest(text.as_bytes()).into())
}

fn code_hash(code: &str) -> Option<[u8; 32]> {
    shaped_hash(CODE_PREFIX, code)
}

/// RFC 7636 §4.1 shape and the S256 comparison.
fn pkce_ok(verifier: &str, challenge: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        && URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

/// Consumes the code `text` names, in its own committed write, so it is single-use whatever
/// follows. `None` for text that is not shaped like a code, or names no live row. A row that
/// does not parse is consumed all the same: the write commits with the row deleted, and the
/// tampering is reported after (fail closed).
///
/// # Errors
/// A store failure, or a tampered row (already consumed).
pub async fn take_code(
    realm: &RealmCtx,
    text: Option<&str>,
) -> Result<Option<codes::CodeRow>, NbmError> {
    let Some(h) = text.and_then(code_hash) else {
        return Ok(None);
    };
    let (now, epoch) = (realm.clock.now(), realm.restore_epoch);
    realm
        .store
        .write(move |tx| match codes::take(tx, &h, now, epoch) {
            Err(e @ StoreError::Tampered(_)) => Ok(Err(e)),
            other => other.map(Ok),
        })
        .await?
        .map_err(Into::into)
}

/// Whether `code` was issued to `client` for exactly `redirect_uri` and `verifier` proves its
/// PKCE challenge.
#[must_use]
pub fn code_matches(
    code: &codes::CodeRow,
    client: &ClientId,
    redirect_uri: &str,
    verifier: &str,
) -> bool {
    code.client_id == *client
        && code.redirect_uri == redirect_uri
        && pkce_ok(verifier, &code.challenge)
}

/// What the second transaction read for the tokens.
struct Granted {
    /// The member's older families for this client the grant ended past the limit.
    superseded: u64,
    sid: Ulid,
    roles: Vec<RoleName>,
    name: Option<String>,
}

/// Runs the grant for the throttled-but-unverified credentials `p`.
pub async fn exchange(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    p: &Presented,
    form: &Form,
) -> Response {
    run(state, realm, ip, p, form).await.unwrap_or_else(|r| r)
}

async fn run(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    p: &Presented,
    form: &Form,
) -> Result<Response, Response> {
    let down = |e: NbmError| unavailable(realm, ROUTE, &e);
    let (now, epoch) = (realm.clock.now(), realm.restore_epoch);
    let taken = take_code(realm, form.get("code")).await.map_err(down)?;
    let client = client_auth::verify(realm, ip, ROUTE, p).await?;
    let verifier = form.get("code_verifier");
    #[cfg(feature = "test-hooks")]
    let verifier = verifier.or_else(|| state.conformance().missing_verifier(&client.client_id));
    let (Some(_), Some(redirect_uri), Some(verifier)) =
        (form.get("code"), form.get("redirect_uri"), verifier)
    else {
        return Err(invalid_request(MISSING));
    };
    // A client mismatch could revoke a family issued from this code, but none can exist yet:
    // families are created only below, from a code this request consumed.
    let code = taken
        .filter(|c| code_matches(c, &client.client_id, redirect_uri, verifier))
        .ok_or_else(invalid_grant)?;
    let ending = crate::admin_busy::ending(realm).map_err(down)?;
    if ending.member(&code.user_id, "token grant") || ending.families_of(client.label.as_ref()) {
        return Err(super::removal_pending());
    }
    let amr: Vec<String> = serde_json::from_str(&code.amr).map_err(|_| {
        down(broken(
            "a stored code's amr is not a JSON list of strings".into(),
        ))
    })?;
    let has = |s: &str| code.scope.split(' ').any(|v| v == s);
    let (profile, offline) = (has("profile"), has("offline_access"));
    let secret = refresh_token::new_secret().map_err(down)?;
    let salt = refresh_token::new_salt().map_err(down)?;
    let (refresh, refresh_hash) = refresh_token::token(&secret, 0, &salt);
    let (gid, jti) = (random_ulid().map_err(down)?, random_ulid().map_err(down)?);
    let (allowed, active) = (client.allowed_roles.clone(), claims::active_roles(realm));
    let (client_id, user, session_hash) = (client.client_id, code.user_id, code.session_hash);
    let label = client.label.clone();
    let scope = code.scope.clone();
    let granted = realm
        .store
        .write(move |tx| {
            // Read again under the write lock: no removal can open before this commits.
            let again = ending.reread()?;
            if again.member(&user, "token grant") || again.families_of(label.as_ref()) {
                return Ok(None);
            }
            let live = sessions::live(tx, &session_hash, now, epoch)?;
            let Some((live, credential_row)) = live
                .filter(|l| l.user_id == user)
                .and_then(|l| l.credential_row.map(|row| (l, row)))
            else {
                return Ok(None);
            };
            let family = NewFamily {
                family: refresh_token::family_key(&secret),
                public_gid: gid,
                client_id,
                user_id: user,
                session_hash,
                credential_row,
                offline,
                scope,
                now,
                session_absolute: live.absolute_expires_at,
            };
            // Past the per-client limit the member's oldest families for this app end.
            let superseded = families::supersede_past_limit(tx, &user, &client_id, now)?;
            families::create_first(tx, &family, &refresh_hash)?;
            Ok(Some(Granted {
                superseded,
                sid: live.public_sid,
                roles: families::token_roles(tx, &user, &allowed, &active)?,
                name: profile
                    .then(|| families::display_name(tx, &user))
                    .transpose()?
                    .flatten(),
            }))
        })
        .await
        .map_err(down)?
        .ok_or_else(invalid_grant)?;
    if granted.superseded > 0 {
        // An app that exchanges codes again and again ends its member's oldest families;
        // the line says why they stopped refreshing.
        realm.logger.emit_coalesced(
            &format!("family_limit_reached {}", realm.realm_id),
            Line::new(
                Level::Info,
                "family_limit_reached",
                format!(
                    "member {user} holds {} live refresh families for client {client_id}; a new grant ends their oldest ({} ended)",
                    families::MAX_LIVE_FAMILIES_PER_CLIENT, granted.superseded
                ),
            )
            .route(ROUTE)
            .realm(&realm.slug),
        );
    }
    let iss = &realm.config.realm.issuer;
    let id = claims::id_token(
        iss,
        &user,
        &client_id,
        now,
        code.auth_time,
        &amr,
        &granted.sid,
        &granted.roles,
        code.nonce.as_deref(),
        granted.name.as_deref(),
    );
    let at = claims::access_token(
        iss,
        &user,
        &client_id,
        now,
        &jti,
        &code.scope,
        code.auth_time,
        &granted.roles,
        &gid,
        (!offline).then_some(&granted.sid),
    );
    match mint::sign_both_or_clean_up(state, realm, id, at, move |realm, e| async move {
        revoke_undelivered(&realm, gid, now, e).await
    })
    .await
    {
        Ok(Minted {
            id_token,
            access_token,
        }) => {
            let mut body = json!({
                "access_token": access_token, "token_type": "Bearer", "expires_in": TOKEN_TTL,
                "id_token": id_token, "refresh_token": refresh, "scope": code.scope,
            });
            // A code from an app enrolment reports its outcome beside the tokens, never in
            // them (contract §4.4).
            if let (Some(o), Value::Object(b)) = (code.enrolment, &mut body) {
                b.insert("enrolment".into(), json!({"outcome": o.as_str()}));
            }
            Ok(no_store_json(StatusCode::OK, &body))
        }
        Err(e) => Err(down(e)),
    }
}

/// Revokes the family `gid` `not_delivered`: its tokens never reached the client. Returns the
/// error to answer with.
async fn revoke_undelivered(realm: &RealmCtx, gid: Ulid, now: i64, e: NbmError) -> NbmError {
    let g = gid.to_string();
    let revoked = realm
        .store
        .write(move |tx| members::revoke_family(tx, &g, "not_delivered", now))
        .await;
    match revoked {
        Ok(()) => e,
        Err(r) => broken(format!(
            "{}; the undelivered family was not revoked: {}",
            e.message, r.message
        )),
    }
}

#[cfg(test)]
#[path = "grant_tests.rs"]
mod tests;

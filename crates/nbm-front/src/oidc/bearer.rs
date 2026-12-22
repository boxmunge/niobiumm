//! Verification of the realm's own tokens when a client presents them back: bearer
//! access tokens at userinfo and `/revoke`, ID-token hints at end-session. The header is the
//! strict ES256 `{alg, kid, typ}` with the expected `typ`, the key is one the JWKS lists
//! (`next`, `active`, `retiring`), the payload has exactly the contract §4.5 claims, `iss` is
//! this realm's issuer and `aud` is a current app client. The signer validated the claim values
//! when it signed, so front only reads them. Refusals carry a static reason label for the log
//! line; the token itself is never logged. The deny list and the live re-checks are the
//! caller's: they need the store, and this module only reads the configuration.
use crate::log::{Level, Line};
use crate::oidc::jwks;
use crate::realm_ctx::RealmCtx;
use nbm_store::ClientKind;
use nbm_types::{ClientId, RoleName, Ulid, UserId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

const ACCESS_TYP: &str = "at+jwt";
const ID_TYP: &str = "JWT";
/// The longest token read at all (the global constraint for `id_token_hint`). Callers bound
/// their input too; this keeps a forgotten bound from reaching the parser.
pub const MAX_TOKEN: usize = 8_192;

/// Whether `iat <= now < exp` is checked. `/revoke` ignores expiry; userinfo enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Enforce,
    Ignore,
}

/// A refused token. The label names the failed rule (a `nbm_jws` error code, `"too_long"`,
/// `"claims"`, `"iss"`, `"aud"`, `"expired"` or `"not_yet_valid"`) and is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

/// An optional claim: absent is `None`, present must be a value of type `T` (never `null`).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// A verified access token's claims (contract §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: UserId,
    pub aud: ClientId,
    pub client_id: ClientId,
    pub exp: i64,
    pub iat: i64,
    pub jti: Ulid,
    pub scope: String,
    pub auth_time: i64,
    pub roles: Vec<RoleName>,
    pub gid: Ulid,
    #[serde(default, deserialize_with = "present")]
    pub sid: Option<Ulid>,
}

/// What end-session needs from a verified ID-token hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintClaims {
    pub sub: UserId,
    pub aud: ClientId,
    pub sid: Ulid,
}

/// The full ID-token claim set (contract §4.5). Only the shape is checked for the claims
/// [`HintClaims`] leaves out.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct IdClaims {
    iss: String,
    sub: UserId,
    aud: ClientId,
    azp: ClientId,
    exp: i64,
    iat: i64,
    auth_time: i64,
    #[serde(default, deserialize_with = "present")]
    nonce: Option<String>,
    amr: Vec<String>,
    sid: Ulid,
    #[serde(default, deserialize_with = "present")]
    name: Option<String>,
    roles: Vec<RoleName>,
}

/// The JWS checks and the claim shape: strict header, `typ`, a listed `kid`, the signature,
/// then exactly the claims of `T`.
fn verified<T: DeserializeOwned>(realm: &RealmCtx, token: &str, typ: &str) -> Result<T, Invalid> {
    if token.len() > MAX_TOKEN {
        return Err(Invalid("too_long"));
    }
    let keys = jwks::listed(&realm.config);
    let payload = nbm_jws::verify_compact(token, &keys, typ).map_err(|e| Invalid(e.code()))?;
    serde_json::from_slice(&payload).map_err(|_| Invalid("claims"))
}

/// `iss` is this realm's issuer, and `aud` equals `peer` (`client_id` or `azp`) and names a
/// current app client of this realm.
fn issued_here(
    realm: &RealmCtx,
    iss: &str,
    aud: &ClientId,
    peer: &ClientId,
) -> Result<(), Invalid> {
    if iss != realm.config.realm.issuer {
        return Err(Invalid("iss"));
    }
    let app =
        (realm.config.clients.iter()).any(|c| c.client_id == *aud && c.kind == ClientKind::App);
    if aud != peer || !app {
        return Err(Invalid("aud"));
    }
    Ok(())
}

/// Logs `bearer_refused` with the reason label, one line per realm and reason per minute. The
/// token is never in it.
pub(crate) fn log_refused(realm: &RealmCtx, route: &'static str, reason: &'static str) {
    realm.logger.emit_coalesced(
        &format!("bearer_refused {} {reason}", realm.realm_id),
        Line::new(
            Level::Info,
            "bearer_refused",
            format!("a bearer token was refused: {reason}"),
        )
        .route(route)
        .realm(&realm.slug),
    );
}

/// Verifies a bearer access token (`typ` `at+jwt`) at `now`.
///
/// # Errors
/// [`Invalid`] with the failed rule's label.
pub fn verify_access(
    realm: &RealmCtx,
    token: &str,
    now: i64,
    expiry: Expiry,
) -> Result<AccessClaims, Invalid> {
    let c: AccessClaims = verified(realm, token, ACCESS_TYP)?;
    issued_here(realm, &c.iss, &c.aud, &c.client_id)?;
    if expiry == Expiry::Enforce {
        if now < c.iat {
            return Err(Invalid("not_yet_valid"));
        }
        if now >= c.exp {
            return Err(Invalid("expired"));
        }
    }
    Ok(c)
}

/// Verifies an ID-token hint (`typ` `JWT`). Expiry is never enforced (contract §4.8).
///
/// # Errors
/// [`Invalid`] with the failed rule's label.
pub fn verify_id_hint(realm: &RealmCtx, token: &str) -> Result<HintClaims, Invalid> {
    let c: IdClaims = verified(realm, token, ID_TYP)?;
    issued_here(realm, &c.iss, &c.aud, &c.azp)?;
    Ok(HintClaims {
        sub: c.sub,
        aud: c.aud,
        sid: c.sid,
    })
}

#[cfg(test)]
#[path = "bearer_tests.rs"]
mod tests;

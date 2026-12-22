//! The gate sign-in redirect (contract §5.2): the gate transaction, the return path and the
//! `302` to the realm's `/authorize` through its gate client. Nothing is written to a store.
use crate::cookies::{TxnPayload, TxnPurpose};
use crate::gate::{callback_uri, cookie};
use crate::http::state::AppState;
use crate::realm_ctx::RealmCtx;
use crate::session::cookie::new_secret;
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_types::{ClientId, ErrorCode, Host, NbmError, RouteId};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The longest return path kept, in bytes.
pub const MAX_RETURN: usize = 1_024;
/// How long a gate transaction lives, in seconds.
pub const LIFETIME: i64 = 600;

/// What a gate transaction carries beyond its payload's realm, host and expiry. `Debug`
/// omits the verifier, `state` and `nonce`.
#[derive(Clone)]
pub struct GateTxn {
    pub route: RouteId,
    /// The path to return to after the callback (see [`return_path`]).
    pub ret: String,
    /// The PKCE verifier: 43 base64url characters.
    pub verifier: String,
    pub state: String,
    pub nonce: String,
}

impl std::fmt::Debug for GateTxn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GateTxn")
            .field("route", &self.route)
            .field("ret", &self.ret)
            .finish_non_exhaustive()
    }
}

/// The payload's `data` member, read only after the MAC has been checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    r: RouteId,
    u: String,
    v: String,
    s: String,
    n: String,
}

impl GateTxn {
    #[must_use]
    pub fn to_data(&self) -> Value {
        serde_json::json!({
            "r": self.route, "u": self.ret, "v": self.verifier, "s": self.state, "n": self.nonce,
        })
    }

    /// `None` for anything but the exact shape [`GateTxn::to_data`] writes.
    #[must_use]
    pub fn from_data(data: &Value) -> Option<Self> {
        let w = Wire::deserialize(data).ok()?;
        Some(Self {
            route: w.r,
            ret: w.u,
            verifier: w.v,
            state: w.s,
            nonce: w.n,
        })
    }
}

/// The return path from `X-Forwarded-Uri`: visible ASCII only, starting with a
/// single `/` and not `//` or `/\`, truncated to [`MAX_RETURN`] bytes. Anything else is `/`.
#[must_use]
pub fn return_path(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "/".to_owned();
    };
    let visible = raw.bytes().all(|b| (0x21..=0x7e).contains(&b));
    let local = raw.starts_with('/') && !raw.starts_with("//") && !raw.starts_with("/\\");
    if !(visible && local) {
        return "/".to_owned();
    }
    // Visible ASCII only, so any byte offset is a character boundary.
    raw.get(..MAX_RETURN.min(raw.len()))
        .unwrap_or("/")
        .to_owned()
}

fn internal(message: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, "report this as a bug")
}

/// Seals a fresh gate transaction for `host` and answers `302` to the realm's `/authorize`
/// with the gate client, its callback on `host`, PKCE S256, `state` and `nonce`. Writes
/// nothing.
///
/// # Errors
/// `internal` when the OS random source fails, the realm has no single gate client, or the
/// transaction cannot be sealed.
pub fn sign_in(
    state: &AppState,
    realm: &RealmCtx,
    gate_client: &ClientId,
    host: &Host,
    route: &RouteId,
    ret: String,
) -> Result<Response, NbmError> {
    let txn = GateTxn {
        route: route.clone(),
        ret,
        verifier: new_secret()?,
        state: TxnPayload::new_id()?,
        nonce: TxnPayload::new_id()?,
    };
    let now = realm.clock.now();
    let payload = TxnPayload {
        purpose: TxnPurpose::GateTxn,
        realm_id: realm.realm_id,
        host: host.clone(),
        id: TxnPayload::new_id()?,
        created_at: now,
        expires_at: now.saturating_add(LIFETIME),
        data: txn.to_data(),
    };
    let sealed = state.mac().seal(TxnPurpose::GateTxn, &payload)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(txn.verifier.as_bytes()));
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &gate_client.to_string())
        .append_pair("redirect_uri", &callback_uri(host.as_str()))
        .append_pair("scope", "openid")
        .append_pair("state", &txn.state)
        .append_pair("nonce", &txn.nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();
    let to = format!("{}/authorize?{query}", realm.config.realm.issuer);
    let to = HeaderValue::try_from(to).map_err(|_| internal("the issuer is not a header value"))?;
    Ok((
        StatusCode::FOUND,
        [(LOCATION, to), (SET_COOKIE, cookie::set_txn(&sealed)?)],
    )
        .into_response())
}

#[cfg(test)]
#[path = "redirect_tests.rs"]
mod tests;

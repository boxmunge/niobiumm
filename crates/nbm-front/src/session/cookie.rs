//! The realm session cookie and the pre-auth cookie (spec §6.1): `__Host-` prefixed, `Secure`,
//! `HttpOnly`, `Path=/`, `SameSite=Lax` and no `Domain`. The value is 256 random bits; only its
//! SHA-256 is ever stored.
use crate::cookies;
use axum::http::{HeaderMap, HeaderValue};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_types::{ErrorCode, NbmError, RealmSlug};
use sha2::{Digest, Sha256};

/// The pre-auth cookie every invite and sign-in ceremony binds to.
pub const PRE: &str = "__Host-nbm-pre";
/// How long the pre-auth cookie lives, in seconds.
pub const PRE_MAX_AGE: i64 = 600;

const ATTRS: &str = "Secure; HttpOnly; SameSite=Lax; Path=/";
/// 32 bytes in unpadded base64url.
const SECRET_LEN: usize = 43;

/// The name of `slug`'s session cookie.
#[must_use]
pub fn session_name(slug: &RealmSlug) -> String {
    format!("__Host-nbm-s-{slug}")
}

/// A fresh secret: 32 bytes from the OS, unpadded base64url (43 characters).
///
/// # Errors
/// `internal` when the OS gives no randomness.
pub fn new_secret() -> Result<String, NbmError> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("the OS gave no randomness: {e}"),
            "Check the host's random source.",
        )
    })?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

/// True for exactly 43 base64url characters.
#[must_use]
pub fn well_formed(v: &str) -> bool {
    v.len() == SECRET_LEN
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The SHA-256 of a cookie value: the only form in which a session is stored.
#[must_use]
pub fn hash(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

/// The pre-auth cookie's value, when present once and well formed.
#[must_use]
pub fn pre_value(headers: &HeaderMap) -> Option<&str> {
    cookies::cookie(headers, PRE).filter(|v| well_formed(v))
}

// The attributes are constants, the name is a validated slug and the value comes from
// `new_secret` (base64url), so the header is always valid ASCII.
#[allow(clippy::expect_used)]
fn header(name: &str, value: &str, max_age: i64) -> HeaderValue {
    debug_assert!(value.is_empty() || well_formed(value));
    HeaderValue::try_from(format!("{name}={value}; {ATTRS}; Max-Age={max_age}"))
        .expect("cookie name and value are visible ASCII")
}

/// `Set-Cookie` for the realm session. `value` must come from [`new_secret`].
#[must_use]
pub fn set_session(value: &str, slug: &RealmSlug, max_age: i64) -> HeaderValue {
    header(&session_name(slug), value, max_age)
}

/// `Set-Cookie` for the pre-auth cookie. `value` must come from [`new_secret`].
#[must_use]
pub fn set_pre(value: &str) -> HeaderValue {
    header(PRE, value, PRE_MAX_AGE)
}

/// `Set-Cookie` that removes the realm session cookie.
#[must_use]
pub fn clear_session(slug: &RealmSlug) -> HeaderValue {
    header(&session_name(slug), "", 0)
}

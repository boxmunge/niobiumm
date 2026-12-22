//! The gate's cookies on a protected host (contract §7): `__Host-bm-gate`, the gate session,
//! and `__Host-bm-gate-txn`, the sign-in transaction. Both are host-only, `Secure`,
//! `HttpOnly`, `SameSite=Lax` and `Path=/`.
use crate::cookies;
use crate::session::cookie::well_formed;
use axum::http::{HeaderMap, HeaderValue};
use nbm_types::{ErrorCode, NbmError};

/// The gate session cookie.
pub const GATE: &str = "__Host-bm-gate";
/// The gate transaction cookie: `TxnPurpose::GateTxn`'s name, which no realm changes.
pub const TXN: &str = "__Host-bm-gate-txn";
/// How long the transaction cookie lives, in seconds.
pub const TXN_MAX_AGE: i64 = 600;

const ATTRS: &str = "Secure; HttpOnly; SameSite=Lax; Path=/";

/// Removes the gate session cookie. A `const`, so a bad literal fails the build, not a request.
const CLEAR: HeaderValue =
    HeaderValue::from_static("__Host-bm-gate=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
/// Removes the gate transaction cookie.
const CLEAR_TXN: HeaderValue = HeaderValue::from_static(
    "__Host-bm-gate-txn=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
);

fn internal(message: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, "report this as a bug")
}

/// The gate cookie's value: sent exactly once by its exact name, and 43 base64url characters.
#[must_use]
pub fn read(headers: &HeaderMap) -> Option<&str> {
    cookies::cookie(headers, GATE).filter(|v| well_formed(v))
}

fn header(name: &str, value: &str, max_age: i64) -> Result<HeaderValue, NbmError> {
    HeaderValue::try_from(format!("{name}={value}; {ATTRS}; Max-Age={max_age}"))
        .map_err(|_| internal("a gate cookie value is not a header value"))
}

/// `Set-Cookie` for the gate session.
///
/// # Errors
/// `internal` unless `value` is a 43-character base64url secret (`session::cookie::new_secret`)
/// and `max_age` is positive.
pub fn set(value: &str, max_age: i64) -> Result<HeaderValue, NbmError> {
    if !well_formed(value) || max_age < 1 {
        return Err(internal(
            "a gate cookie must be a 43-character secret with a positive lifetime",
        ));
    }
    header(GATE, value, max_age)
}

/// `Set-Cookie` that removes the gate session cookie.
#[must_use]
pub fn clear() -> HeaderValue {
    CLEAR
}

/// `Set-Cookie` for the gate transaction. `value` comes from `MacKey::seal`.
///
/// # Errors
/// `internal` when `value` cannot be a cookie value.
pub fn set_txn(value: &str) -> Result<HeaderValue, NbmError> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(internal(
            "a sealed gate transaction is not base64url and `.`",
        ));
    }
    header(TXN, value, TXN_MAX_AGE)
}

/// `Set-Cookie` that removes the gate transaction cookie.
#[must_use]
pub fn clear_txn() -> HeaderValue {
    CLEAR_TXN
}

#[cfg(test)]
#[path = "cookie_tests.rs"]
mod tests;

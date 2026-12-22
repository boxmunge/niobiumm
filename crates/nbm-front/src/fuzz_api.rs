//! Fuzz-only entry points, compiled only under `cfg(fuzzing)` (set by cargo-fuzz): thin
//! wrappers that call private parsers, with no logic of their own.
use crate::cookies::{MacKey, TxnPurpose};
use crate::oidc::token::Form;

/// Wraps `oidc::token::Form::parse`.
///
/// # Errors
/// As `Form::parse`.
pub fn token_form(body: &[u8]) -> Result<Form, &'static str> {
    Form::parse(body)
}

/// Wraps `MacKey::seal_raw`, the format `open` checks: a fuzzed body sealed this way reaches
/// post-MAC parsing.
#[must_use]
pub fn txn_wrap(key: &MacKey, purpose: TxnPurpose, body: &[u8]) -> String {
    key.seal_raw(purpose, body)
}

//! ES256 compact JWS signing and verification, JWK and RFC 7638 thumbprints.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

mod compact;
mod error;
mod jwk;

#[cfg(feature = "test-hooks")]
pub use compact::verify_compact_any_typ;
pub use compact::{sign_compact, verify_compact};
pub use error::JwsError;
pub use jwk::{thumbprint, PublicJwk, SigningKey};

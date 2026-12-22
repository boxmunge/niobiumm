//! Verification and key errors. Each carries a stable code and a fix hint.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwsError {
    /// The token or a key is structurally invalid.
    Malformed(&'static str),
    /// The header `alg` is not `ES256`.
    UnsupportedAlg,
    /// The header `typ` differs from the expected one.
    TypMismatch,
    /// No supplied key has the header's `kid`.
    UnknownKid,
    /// The signature does not verify.
    BadSignature,
    /// A key could not be constructed.
    InvalidKey(&'static str),
}

impl JwsError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "jws_malformed",
            Self::UnsupportedAlg => "jws_unsupported_alg",
            Self::TypMismatch => "jws_typ_mismatch",
            Self::UnknownKid => "jws_unknown_kid",
            Self::BadSignature => "jws_bad_signature",
            Self::InvalidKey(_) => "jws_invalid_key",
        }
    }

    pub fn fix(&self) -> &'static str {
        match self {
            Self::Malformed(_) => {
                "send a compact JWS: three base64url segments with an {alg,kid,typ} header"
            }
            Self::UnsupportedAlg => "sign with ES256",
            Self::TypMismatch => "present the token type the endpoint expects",
            Self::UnknownKid => "refresh the JWKS and retry with a listed key",
            Self::BadSignature => "obtain a fresh token from the issuer",
            Self::InvalidKey(_) => "supply a valid P-256 key",
        }
    }
}

impl fmt::Display for JwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed JWS: {why}"),
            Self::UnsupportedAlg => f.write_str("header alg is not ES256"),
            Self::TypMismatch => f.write_str("header typ does not match the expected type"),
            Self::UnknownKid => f.write_str("no key with the header kid"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::InvalidKey(why) => write!(f, "invalid key: {why}"),
        }
    }
}

impl std::error::Error for JwsError {}

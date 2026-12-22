//! Compact JWS (RFC 7515) with ES256: `b64(header).b64(payload).b64(r||s)`.
//!
//! High-S signatures: `p256`'s `verify` does not reject them (it does not
//! normalise `s`), and neither do we. Tokens are not identified by their
//! signature bytes, so malleability buys an attacker nothing.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::Signature;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::error::JwsError;
use crate::jwk::{PublicJwk, SigningKey};

/// Strict header: a JSON object with exactly the string members alg, kid, typ,
/// each once. Arrays, extra, missing, duplicate or non-string members are refused.
struct Header {
    alg: String,
    kid: String,
    typ: String,
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Header;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with exactly alg, kid and typ")
            }

            // No visit_seq: a JSON array is refused.
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Header, A::Error> {
                let (mut alg, mut kid, mut typ) = (None, None, None);
                while let Some(key) = m.next_key::<String>()? {
                    let slot = match key.as_str() {
                        "alg" => &mut alg,
                        "kid" => &mut kid,
                        "typ" => &mut typ,
                        _ => return Err(de::Error::custom("unexpected header member")),
                    };
                    if slot.replace(m.next_value::<String>()?).is_some() {
                        return Err(de::Error::custom("duplicate header member"));
                    }
                }
                match (alg, kid, typ) {
                    (Some(alg), Some(kid), Some(typ)) => Ok(Header { alg, kid, typ }),
                    _ => Err(de::Error::custom("missing header member")),
                }
            }
        }
        d.deserialize_map(V)
    }
}

/// Sign `claims_json` (opaque bytes) with header `{"alg":"ES256","kid":<thumbprint>,"typ":<typ>}`.
pub fn sign_compact(key: &SigningKey, typ: &str, claims_json: &[u8]) -> String {
    let json_str = |s: &str| Value::String(s.to_owned()).to_string();
    let header = format!(
        r#"{{"alg":"ES256","kid":{},"typ":{}}}"#,
        json_str(&key.public_jwk().kid),
        json_str(typ)
    );
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let sig: Signature = key.inner.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

/// Verify a token and return its payload bytes. The header must be exactly
/// `{alg:"ES256",kid,typ}`, `typ` must equal `expected_typ`, and `kid` must name
/// one of `keys`.
pub fn verify_compact(
    token: &str,
    keys: &[PublicJwk],
    expected_typ: &str,
) -> Result<Vec<u8>, JwsError> {
    let (signing_input, header_b64, payload_b64, sig_b64) = split(token)?;
    let header: Header = serde_json::from_slice(&decode(
        header_b64,
        "header is not canonical unpadded base64url",
    )?)
    .map_err(|_| JwsError::Malformed("header is not the strict {alg,kid,typ} object"))?;
    if header.alg != "ES256" {
        return Err(JwsError::UnsupportedAlg);
    }
    if header.typ != expected_typ {
        return Err(JwsError::TypMismatch);
    }
    let jwk = keys
        .iter()
        .find(|k| k.kid == header.kid)
        .ok_or(JwsError::UnknownKid)?;
    verify_signature(signing_input, sig_b64, jwk)?;
    decode(payload_b64, "payload is not canonical unpadded base64url")
}

/// Test-only: verify against one key, requiring just `alg == ES256` in the
/// header (no `kid`/`typ` rules). For RFC 7515 §A.3, whose header is `{"alg":"ES256"}`.
#[cfg(feature = "test-hooks")]
pub fn verify_compact_any_typ(token: &str, key: &PublicJwk) -> Result<Vec<u8>, JwsError> {
    let (signing_input, header_b64, payload_b64, sig_b64) = split(token)?;
    let header: Value = serde_json::from_slice(&decode(
        header_b64,
        "header is not canonical unpadded base64url",
    )?)
    .map_err(|_| JwsError::Malformed("header is not JSON"))?;
    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err(JwsError::UnsupportedAlg);
    }
    verify_signature(signing_input, sig_b64, key)?;
    decode(payload_b64, "payload is not canonical unpadded base64url")
}

fn split(token: &str) -> Result<(&str, &str, &str, &str), JwsError> {
    let (signing_input, sig) = token
        .rsplit_once('.')
        .ok_or(JwsError::Malformed("expected three dot-separated segments"))?;
    let (header, payload) = signing_input
        .split_once('.')
        .ok_or(JwsError::Malformed("expected three dot-separated segments"))?;
    if payload.contains('.') {
        return Err(JwsError::Malformed("expected exactly three segments"));
    }
    Ok((signing_input, header, payload, sig))
}

fn decode(segment: &str, what: &'static str) -> Result<Vec<u8>, JwsError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| JwsError::Malformed(what))
}

fn verify_signature(signing_input: &str, sig_b64: &str, jwk: &PublicJwk) -> Result<(), JwsError> {
    let sig_bytes = decode(sig_b64, "signature is not canonical unpadded base64url")?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| JwsError::Malformed("signature is not 64 bytes of r||s"))?;
    jwk.verifying_key()?
        .verify(signing_input.as_bytes(), &sig)
        .map_err(|_| JwsError::BadSignature)
}

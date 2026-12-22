//! P-256 signing keys, public JWKs and the RFC 7638 thumbprint.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::VerifyingKey;
use p256::elliptic_curve::sec1::Coordinates;
use p256::elliptic_curve::Generate;
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::JwsError;

/// An EC P-256 public key as published in a JWKS (contract §4.9).
///
/// Deserialising checks that `x` and `y` are canonical 32-byte base64url.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PublicJwkWire")]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
    pub kid: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub use_: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicJwkWire {
    kty: String,
    crv: String,
    x: String,
    y: String,
    kid: String,
    alg: String,
    #[serde(rename = "use")]
    use_: String,
}

fn coordinate_bytes(coord: &str) -> Result<Vec<u8>, JwsError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(coord)
        .map_err(|_| JwsError::InvalidKey("coordinate is not base64url"))?;
    if bytes.len() != 32 {
        return Err(JwsError::InvalidKey("coordinate is not 32 bytes"));
    }
    Ok(bytes)
}

impl TryFrom<PublicJwkWire> for PublicJwk {
    type Error = JwsError;

    fn try_from(w: PublicJwkWire) -> Result<Self, JwsError> {
        coordinate_bytes(&w.x)?;
        coordinate_bytes(&w.y)?;
        Ok(Self {
            kty: w.kty,
            crv: w.crv,
            x: w.x,
            y: w.y,
            kid: w.kid,
            alg: w.alg,
            use_: w.use_,
        })
    }
}

impl PublicJwk {
    /// Build the verifying key, checking the JWK's fixed parameters, coordinate
    /// lengths and curve membership.
    pub(crate) fn verifying_key(&self) -> Result<VerifyingKey, JwsError> {
        if self.kty != "EC" || self.crv != "P-256" {
            return Err(JwsError::InvalidKey("kty/crv must be EC/P-256"));
        }
        let mut sec1 = vec![0x04];
        for coord in [&self.x, &self.y] {
            let bytes = coordinate_bytes(coord)?;
            sec1.extend_from_slice(&bytes);
        }
        VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| JwsError::InvalidKey("point is not on the P-256 curve"))
    }
}

/// RFC 7638 thumbprint: SHA-256 over `{"crv":"P-256","kty":"EC","x":..,"y":..}`,
/// base64url without padding.
pub fn thumbprint(jwk: &PublicJwk) -> String {
    // Escaped via serde_json so hand-built (unvalidated) fields cannot inject members.
    let q = |v: &str| serde_json::Value::String(v.to_owned()).to_string();
    let input = format!(
        r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
        q(&jwk.x),
        q(&jwk.y)
    );
    URL_SAFE_NO_PAD.encode(Sha256::digest(input.as_bytes()))
}

/// A P-256 ECDSA signing key. The inner key zeroizes on drop.
pub struct SigningKey {
    pub(crate) inner: p256::ecdsa::SigningKey,
    jwk: PublicJwk,
}

impl ZeroizeOnDrop for SigningKey {}

impl SigningKey {
    pub fn from_scalar_bytes(scalar: &[u8; 32]) -> Result<Self, JwsError> {
        // `from_slice` borrows, so no un-zeroized FieldBytes copy is made.
        let copy = Zeroizing::new(*scalar);
        let inner = p256::ecdsa::SigningKey::from_slice(copy.as_slice())
            .map_err(|_| JwsError::InvalidKey("scalar is zero or not below the group order"))?;
        Self::from_inner(inner)
    }

    pub fn generate(rng: &mut impl CryptoRng) -> Result<Self, JwsError> {
        Self::from_inner(p256::ecdsa::SigningKey::generate_from_rng(rng))
    }

    pub fn public_jwk(&self) -> PublicJwk {
        self.jwk.clone()
    }

    fn from_inner(inner: p256::ecdsa::SigningKey) -> Result<Self, JwsError> {
        let point = inner.verifying_key().to_sec1_point(false);
        let Coordinates::Uncompressed { x, y } = point.coordinates() else {
            return Err(JwsError::InvalidKey("public point is not an affine point"));
        };
        let mut jwk = PublicJwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode(x),
            y: URL_SAFE_NO_PAD.encode(y),
            kid: String::new(),
            alg: "ES256".into(),
            use_: "sig".into(),
        };
        jwk.kid = thumbprint(&jwk);
        Ok(Self { inner, jwk })
    }
}

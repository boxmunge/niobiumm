//! The refresh token's text (contract §1, §4.4): `nbmrt_` and 43 base64url characters that
//! encode 32 bytes: the family's secret id (16 random bytes), the token's generation (4
//! bytes, big-endian) and 12 random bytes. The store keeps only the SHA-256 of the secret id
//! and of the whole text.
use crate::ceremony::engine::random_bytes;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::refresh::{FamilyKey, Presented};
use nbm_types::NbmError;
use sha2::{Digest, Sha256};

const PREFIX: &str = "nbmrt_";

/// A family's secret id, carried only inside its tokens.
pub(crate) type Secret = [u8; 16];

/// A token's random part.
pub(crate) type Salt = [u8; 12];

/// The store's key for the family whose secret id is `secret`.
pub(crate) fn family_key(secret: &Secret) -> FamilyKey {
    Sha256::digest(secret).into()
}

/// A new family's secret id.
///
/// # Errors
/// The system random source failed.
pub(crate) fn new_secret() -> Result<Secret, NbmError> {
    random_bytes()
}

/// A new token's random part.
///
/// # Errors
/// The system random source failed.
pub(crate) fn new_salt() -> Result<Salt, NbmError> {
    random_bytes()
}

/// The token of generation `generation` in the family `secret`, and its stored hash.
pub(crate) fn token(secret: &Secret, generation: u32, salt: &Salt) -> (String, [u8; 32]) {
    let mut body = [0u8; 32];
    let (s, rest) = body.split_at_mut(16);
    let (g, r) = rest.split_at_mut(4);
    s.copy_from_slice(secret);
    g.copy_from_slice(&generation.to_be_bytes());
    r.copy_from_slice(salt);
    let text = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(body));
    let hash = Sha256::digest(text.as_bytes()).into();
    (text, hash)
}

/// What `text` says as a refresh token, with the family's secret id; `None` for text not
/// shaped like one.
pub(crate) fn parse(text: &str) -> Option<(Presented, Secret)> {
    let body = text.strip_prefix(PREFIX)?;
    if body.len() != 43 {
        return None;
    }
    let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(body).ok()?.try_into().ok()?;
    let (s, rest) = raw.split_at(16);
    let (g, _) = rest.split_at(4);
    let secret: Secret = s.try_into().ok()?;
    let generation = u32::from_be_bytes(g.try_into().ok()?);
    let presented = Presented {
        family: family_key(&secret),
        generation,
        token_hash: Sha256::digest(text.as_bytes()).into(),
    };
    Some((presented, secret))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_token_reads_back_as_its_family_and_generation() {
        let (secret, salt) = (new_secret().unwrap(), new_salt().unwrap());
        let (text, hash) = token(&secret, 7, &salt);
        assert_eq!(text.len(), PREFIX.len() + 43);
        let (p, s) = parse(&text).unwrap();
        assert_eq!(
            (p.family, p.generation, p.token_hash, s),
            (family_key(&secret), 7, hash, secret)
        );
        assert!(parse("nbmrt_short").is_none());
        assert!(parse(&format!("nbmrt_{}", "*".repeat(43))).is_none());
    }
}

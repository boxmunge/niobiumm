//! Randomness from the OS: client secrets (contract §1: `nbmcs_` + 43 base64url characters
//! of 256 bits) and fresh ids. Only a secret's SHA-256 is ever stored.
use base64::Engine;
use nbm_types::{ClientId, Drawn, NbmError, RealmId, Sha256Hex};
use sha2::{Digest, Sha256};

pub use nbm_store::invite_token::random_bytes;

/// A new `cl_` id.
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub fn new_client_id() -> Result<ClientId, NbmError> {
    Ok(ClientId::random(&mut Drawn(random_bytes()?)))
}

/// A new `rlm_` id.
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub fn new_realm_id() -> Result<RealmId, NbmError> {
    Ok(RealmId::random(&mut Drawn(random_bytes()?)))
}

/// A client secret. It is written to the socket once and never logged, journaled, put in an
/// intent or audited; `Debug` doesn't show it.
pub struct ClientSecret(String);

impl std::fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientSecret(<redacted>)")
    }
}

impl ClientSecret {
    /// A fresh secret and its SHA-256 (the only form that is stored).
    ///
    /// # Errors
    /// `internal` when the OS can't provide randomness.
    pub fn generate() -> Result<(Self, Sha256Hex), NbmError> {
        let raw: [u8; 32] = random_bytes()?;
        let text = format!(
            "nbmcs_{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
        );
        let hash = Sha256Hex::from_bytes(&Sha256::digest(text.as_bytes()).into());
        Ok((Self(text), hash))
    }

    /// The secret itself, for the reply only.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn secrets_have_the_contract_shape_and_differ() {
        let (a, ha) = ClientSecret::generate().unwrap();
        let (b, _) = ClientSecret::generate().unwrap();
        let rest = a.expose().strip_prefix("nbmcs_").unwrap();
        assert_eq!(rest.len(), 43);
        assert!(rest
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
        assert_ne!(a.expose(), b.expose());
        assert_eq!(
            ha,
            Sha256Hex::from_bytes(&Sha256::digest(a.expose().as_bytes()).into())
        );
        assert!(!format!("{a:?}").contains("nbmcs_"));
        assert_ne!(new_client_id().unwrap(), new_client_id().unwrap());
    }
}

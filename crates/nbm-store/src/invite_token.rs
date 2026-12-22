//! Invite tokens (contract §1: `nbmiv_` + 43 base64url characters of 256 bits), app enrolment
//! tokens (`nbmen_`, contract §4.10), invite lifetime bounds (contract §6.11) and fresh invite
//! ids. Only a token's SHA-256 is stored.
//! Shared by the admin socket and `front`'s admin pages.
use base64::Engine;
use nbm_types::{Drawn, ErrorCode, InviteId, NbmError};
use sha2::{Digest, Sha256};

/// An invite's lifetime when the request names none, in seconds (3 days).
pub const INVITE_TTL_DEFAULT: i64 = 259_200;
/// The shortest lifetime a request may ask for, in seconds (10 minutes).
pub const INVITE_TTL_MIN: i64 = 600;
/// The longest lifetime a request may ask for, in seconds (14 days).
pub const INVITE_TTL_MAX: i64 = 1_209_600;

/// `N` bytes from the OS CSPRNG.
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], NbmError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!(
                "The operating system could not provide random bytes ({e}); nothing was changed."
            ),
            "Check the host's entropy source, then retry.",
        )
    })?;
    Ok(b)
}

/// An invite token. It is shown once, inside the invite URL, and never logged, journaled,
/// put in an intent or audited; `Debug` doesn't show it.
pub struct InviteToken(String);

impl std::fmt::Debug for InviteToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InviteToken(<redacted>)")
    }
}

impl InviteToken {
    /// A fresh token and the SHA-256 of its full text (the only form that is stored).
    ///
    /// # Errors
    /// `internal` when the OS can't provide randomness.
    pub fn generate() -> Result<(Self, [u8; 32]), NbmError> {
        mint("nbmiv_").map(|(t, h)| (Self(t), h))
    }

    /// The invite URL for the reply only: `<issuer>/invite#<token>`.
    #[must_use]
    pub fn url(&self, issuer: &str) -> String {
        format!("{issuer}/invite#{}", self.0)
    }
}

/// An app enrolment token. It is returned once, in the `/enrol` reply, and never logged,
/// journaled or audited; `Debug` doesn't show it.
pub struct EnrolmentToken(String);

impl std::fmt::Debug for EnrolmentToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrolmentToken(<redacted>)")
    }
}

impl EnrolmentToken {
    /// A fresh token and the SHA-256 of its full text (the only form that is stored).
    ///
    /// # Errors
    /// `internal` when the OS can't provide randomness.
    pub fn generate() -> Result<(Self, [u8; 32]), NbmError> {
        mint("nbmen_").map(|(t, h)| (Self(t), h))
    }

    /// The token text, for the reply only.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `prefix` + 256 random bits as unpadded base64url, and the SHA-256 of that text.
fn mint(prefix: &str) -> Result<(String, [u8; 32]), NbmError> {
    let raw: [u8; 32] = random_bytes()?;
    let text = format!(
        "{prefix}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let hash = Sha256::digest(text.as_bytes()).into();
    Ok((text, hash))
}

/// A new `inv_` id.
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub fn new_invite_id() -> Result<InviteId, NbmError> {
    Ok(InviteId::random(&mut Drawn(random_bytes()?)))
}

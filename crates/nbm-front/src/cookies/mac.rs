//! The in-memory MAC key (spec §2.3): 256 bits from the OS CSPRNG at start-up, never written
//! anywhere and never leaving the process. A restart drops every value it protected.
use hmac::{Hmac, KeyInit, Mac};
use nbm_types::{ErrorCode, NbmError};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The length of a MAC in bytes.
pub const MAC_LEN: usize = 32;

/// The process's MAC key. Not `Clone`; its `Debug` never shows the bytes; zeroized on drop.
pub struct MacKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MacKey(..)")
    }
}

impl MacKey {
    /// Draws a fresh 256-bit key from the OS CSPRNG.
    ///
    /// # Errors
    /// `internal` when the OS random source fails.
    pub fn generate() -> Result<MacKey, NbmError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|e| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!("cannot draw the in-memory MAC key from the OS random source: {e}"),
                "check that the OS random source is available, then restart front",
            )
        })?;
        Ok(MacKey { bytes })
    }

    /// HMAC-SHA256 over `label || parts…`.
    ///
    /// The label set is closed: `gate-txn` and `authz` (transaction cookies) and `form` (form
    /// tokens, whose purpose labels follow as the first part). A new label must not be a
    /// prefix of an existing one, nor have one as its prefix, so one use can never stand in
    /// for another. Every part after the label is fixed-width or self-delimiting, which keeps
    /// the concatenation unambiguous.
    pub(crate) fn mac(&self, label: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
        #[allow(clippy::expect_used)] // HMAC accepts a key of any length.
        let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(self.bytes.as_slice())
            .expect("HMAC takes any key length");
        h.update(label);
        for p in parts {
            h.update(p);
        }
        h.finalize().into_bytes().into()
    }

    /// Constant-time check of `given` against the MAC of `label || parts…`. A `given` of the
    /// wrong length is refused.
    pub(crate) fn verify(&self, label: &[u8], parts: &[&[u8]], given: &[u8]) -> bool {
        let expected = self.mac(label, parts);
        given.len() == MAC_LEN && bool::from(expected.as_slice().ct_eq(given))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_differ_and_debug_hides_bytes() {
        let a = MacKey::generate().unwrap();
        let b = MacKey::generate().unwrap();
        assert_ne!(a.mac(b"x", &[b"y"]), b.mac(b"x", &[b"y"]));
        assert_eq!(a.mac(b"x", &[b"y"]), a.mac(b"x", &[b"y"]));
        assert_eq!(format!("{a:?}"), "MacKey(..)");
    }

    #[test]
    fn verify_refuses_wrong_length_and_wrong_mac() {
        let k = MacKey::generate().unwrap();
        let m = k.mac(b"l", &[b"p"]);
        assert!(k.verify(b"l", &[b"p"], &m));
        assert!(!k.verify(b"l", &[b"q"], &m));
        assert!(!k.verify(b"l", &[b"p"], &m[..31]));
        assert!(!k.verify(b"l", &[b"p"], &[]));
    }
}

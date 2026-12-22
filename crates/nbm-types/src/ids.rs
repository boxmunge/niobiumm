//! ULIDs and the prefixed ids built on them (contract §1).
use crate::error::NbmError;
use rand_core::Rng;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::fmt;

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const LEN: usize = 26;

/// ULID-shaped: 26 lowercase Crockford chars, 128 random bits, no timestamp
/// (creation time is not leaked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ulid(u128);

fn bad(what: &str) -> NbmError {
    NbmError::invalid(
        format!("{what} must be 26 lowercase Crockford base32 characters matching ^[0-7][0-9a-hjkmnp-tv-z]{{25}}$ (contract §1)"),
        "Use the id exactly as the IdP issued it, in lowercase.",
    )
}

impl Ulid {
    /// 128 random bits from `rng`. Ids are never derived from anything.
    pub fn random(rng: &mut impl Rng) -> Self {
        let mut b = [0u8; 16];
        rng.fill_bytes(&mut b);
        Self(u128::from_be_bytes(b))
    }

    /// An id from 128 bits the caller already drew from a secure source.
    #[must_use]
    pub fn from_bytes(b: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(b))
    }

    /// # Errors
    /// `invalid_value` unless `s` is a lowercase 26-character ULID.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        if s.len() != LEN {
            return Err(bad("An id"));
        }
        let mut acc: u128 = 0;
        for (i, c) in s.bytes().enumerate() {
            let v = ALPHABET
                .iter()
                .position(|&a| a == c)
                .ok_or_else(|| bad("An id"))?;
            if i == 0 && v > 7 {
                return Err(bad("An id"));
            }
            // At most 128 bits survive: the first digit is 0-7 (3 bits) and 25 more follow (125).
            acc = (acc << 5) | u128::try_from(v).map_err(|_| bad("An id"))?;
        }
        Ok(Self(acc))
    }
}

impl fmt::Display for Ulid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::with_capacity(LEN);
        let mut shift: u32 = 125; // the first digit carries the top 3 bits
        for _ in 0..LEN {
            let digit = self.0.checked_shr(shift).ok_or(fmt::Error)? & 31;
            shift = shift.saturating_sub(5);
            let idx = usize::try_from(digit).map_err(|_| fmt::Error)?;
            out.push(char::from(*ALPHABET.get(idx).ok_or(fmt::Error)?));
        }
        f.write_str(&out)
    }
}

impl std::str::FromStr for Ulid {
    type Err = NbmError;
    fn from_str(s: &str) -> Result<Self, NbmError> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Ulid {
    type Error = NbmError;
    fn try_from(s: String) -> Result<Self, NbmError> {
        Self::parse(&s)
    }
}

impl From<Ulid> for String {
    fn from(u: Ulid) -> String {
        u.to_string()
    }
}

impl Serialize for Ulid {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Ulid {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(|e| serde::de::Error::custom(e.message))
    }
}

macro_rules! prefixed_id {
    ($(#[$m:meta])* $name:ident, $prefix:literal) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Ulid);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            #[must_use]
            pub fn new(u: Ulid) -> Self {
                Self(u)
            }

            pub fn random(rng: &mut impl Rng) -> Self {
                Self(Ulid::random(rng))
            }

            #[must_use]
            pub fn ulid(&self) -> Ulid {
                self.0
            }

            /// # Errors
            /// `invalid_value` unless `s` is the prefix followed by a lowercase ULID.
            pub fn parse(s: &str) -> Result<Self, NbmError> {
                let what = concat!("An id with prefix ", $prefix);
                let rest = s.strip_prefix($prefix).ok_or_else(|| {
                    NbmError::invalid(
                        format!("{what} must start with `{}` (contract §1)", $prefix),
                        concat!("Use the id exactly as issued, starting with ", $prefix, "."),
                    )
                })?;
                Ulid::parse(rest).map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}", $prefix, self.0)
            }
        }
        impl std::str::FromStr for $name {
            type Err = NbmError;
            fn from_str(s: &str) -> Result<Self, NbmError> {
                Self::parse(s)
            }
        }
        impl TryFrom<String> for $name {
            type Error = NbmError;
            fn try_from(s: String) -> Result<Self, NbmError> {
                Self::parse(&s)
            }
        }
        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.to_string()
            }
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                Self::parse(&s).map_err(|e| serde::de::Error::custom(e.message))
            }
        }
    };
}

prefixed_id!(
    /// `rlm_` + ULID.
    RealmId, "rlm_"
);
prefixed_id!(
    /// `cl_` + ULID.
    ClientId, "cl_"
);
prefixed_id!(
    /// `inv_` + ULID.
    InviteId, "inv_"
);

/// A bare ULID. It is the OIDC `sub` and is opaque.
pub type UserId = Ulid;

/// Hands out bytes already drawn from the OS, so id generation itself can't fail.
pub struct Drawn(pub [u8; 16]);

impl rand_core::TryRng for Drawn {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let [a, b, c, d, ..] = self.0;
        Ok(u32::from_le_bytes([a, b, c, d]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let [a, b, c, d, e, f, g, h, ..] = self.0;
        Ok(u64::from_le_bytes([a, b, c, d, e, f, g, h]))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for (d, s) in dst.iter_mut().zip(self.0.iter().cycle()) {
            *d = *s;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u8);
    impl rand_core::TryRng for Fixed {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
            d.fill(self.0);
            Ok(())
        }
    }

    #[test]
    fn ulid_roundtrip_lowercase() {
        let u = Ulid::parse("01jf0000000000000000000000").unwrap();
        assert_eq!(u.to_string(), "01jf0000000000000000000000");
    }

    #[test]
    fn ulid_uppercase_refused() {
        assert_eq!(
            Ulid::parse("01JF0000000000000000000000").unwrap_err().code,
            crate::ErrorCode::InvalidValue
        );
    }

    #[test]
    fn ulid_rejects_bad_shapes() {
        for s in [
            "",
            "01jf000000000000000000000",
            "01jf00000000000000000000000",
            "81jf0000000000000000000000",
            "01jf000000000000000000000i",
            "01jf000000000000000000000l",
            "01jf000000000000000000000o",
            "01jf000000000000000000000u",
        ] {
            assert!(Ulid::parse(s).is_err(), "{s}");
        }
    }

    #[test]
    fn random_ids_roundtrip_including_extremes() {
        for b in [0u8, 0xff, 0x5a] {
            let u = Ulid::random(&mut Fixed(b));
            assert_eq!(Ulid::parse(&u.to_string()).unwrap(), u);
        }
        assert_eq!(
            Ulid::random(&mut Fixed(0xff)).to_string(),
            "7zzzzzzzzzzzzzzzzzzzzzzzzz"
        );
    }

    #[test]
    fn drawn_feeds_ulid() {
        let a = Ulid::random(&mut Drawn([1; 16]));
        assert_eq!(a, Ulid::random(&mut Drawn([1; 16])));
        assert_ne!(a, Ulid::random(&mut Drawn([2; 16])));
        assert_eq!(Ulid::parse(&a.to_string()).unwrap(), a);
    }

    #[test]
    fn prefixed_ids() {
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        assert_eq!(id.to_string(), "rlm_01jf0000000000000000000000");
        assert!(RealmId::parse("cl_01jf0000000000000000000000").is_err());
        assert!(ClientId::parse("01jf0000000000000000000000").is_err());
        assert!(InviteId::parse("inv_01jf0000000000000000000000").is_ok());
        assert!(InviteId::parse("inv_01JF0000000000000000000000").is_err());
    }

    #[test]
    fn serde_roundtrip() {
        let id: ClientId = serde_json::from_str("\"cl_01jf0000000000000000000000\"").unwrap();
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"cl_01jf0000000000000000000000\""
        );
        assert!(serde_json::from_str::<ClientId>("\"cl_x\"").is_err());
    }
}

//! Names: realm slug, client label, role name, route id, host (contract §1).
use crate::error::NbmError;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

fn refuse(what: &str, rule: &str, fix: &str) -> NbmError {
    NbmError::invalid(format!("{what} must match {rule} (contract §1)"), fix)
}

/// `^[a-z0-9][a-z0-9-]{0,62}$`, no `--`, no trailing `-`.
fn slug_shaped(s: &str) -> bool {
    let mut it = s.bytes();
    let first_ok = it
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first_ok
        && s.len() <= 63
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !s.contains("--")
        && !s.ends_with('-')
}

const SLUG_RULE: &str = "^[a-z0-9][a-z0-9-]{0,62}$ with no `--` and no trailing `-`";
const SLUG_FIX: &str = "Use lowercase letters, digits and single hyphens, at most 63 characters, not ending in a hyphen.";

const RESERVED: [&str; 4] = ["platform", "boxmunge", "admin", "system"];

macro_rules! name_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);
        string_newtype!($name);
    };
}

name_type!(
    /// A realm slug. `platform`, `boxmunge`, `admin` and `system` are reserved.
    RealmSlug
);
name_type!(
    /// A client label: slug rules without the reserved names.
    Label
);
name_type!(
    /// `^[a-z][a-z0-9_-]{0,31}$`
    RoleName
);
name_type!(
    /// `^[a-z0-9][a-z0-9._-]{0,63}$`
    RouteId
);
name_type!(
    /// A lowercase ASCII A-label DNS name. Not an IP literal, wildcard, port or trailing dot.
    Host
);

impl RealmSlug {
    /// # Errors
    /// `invalid_value` on a pattern violation or a reserved name.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        if !slug_shaped(s) {
            return Err(refuse("A realm slug", SLUG_RULE, SLUG_FIX));
        }
        if RESERVED.contains(&s) {
            return Err(NbmError::invalid(
                format!("The realm slug `{s}` is reserved (contract §1: platform, boxmunge, admin, system)"),
                "Choose a different realm slug.",
            ));
        }
        Ok(Self(s.to_owned()))
    }
}

impl Label {
    /// # Errors
    /// `invalid_value` on a pattern violation.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        if !slug_shaped(s) {
            return Err(refuse("A client label", SLUG_RULE, SLUG_FIX));
        }
        Ok(Self(s.to_owned()))
    }
}

impl RoleName {
    /// # Errors
    /// `invalid_value` on a pattern violation.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let ok = s.len() <= 32
            && s.bytes().next().is_some_and(|c| c.is_ascii_lowercase())
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-');
        if !ok {
            return Err(refuse(
                "A role name",
                "^[a-z][a-z0-9_-]{0,31}$",
                "Start with a lowercase letter, then use lowercase letters, digits, `_` or `-`, at most 32 characters.",
            ));
        }
        Ok(Self(s.to_owned()))
    }
}

impl RouteId {
    /// # Errors
    /// `invalid_value` on a pattern violation.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let ok = s.len() <= 64
            && s.bytes()
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && s.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            });
        if !ok {
            return Err(refuse(
                "A route id",
                "^[a-z0-9][a-z0-9._-]{0,63}$",
                "Use lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit, at most 64 characters.",
            ));
        }
        Ok(Self(s.to_owned()))
    }
}

fn label_ok(l: &str) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !l.starts_with('-')
        && !l.ends_with('-')
}

impl Host {
    /// # Errors
    /// `invalid_value` unless `s` is a lowercase ASCII DNS name that isn't an IP literal.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let fix = "Use a lowercase DNS name (IDNs in A-label form) with no port, wildcard, trailing dot or IP address.";
        let shaped = !s.is_empty() && s.len() <= 253 && s.split('.').all(label_ok);
        if !shaped {
            return Err(refuse(
                "A host",
                "a lowercase ASCII DNS name of at most 253 characters, labels of at most 63, no port, wildcard or trailing dot",
                fix,
            ));
        }
        // WHATWG "ends in a number": browsers read a numeric or 0x-hex last label as an IPv4 address.
        let last_numeric = s.rsplit('.').next().is_some_and(|l| {
            l.bytes().all(|c| c.is_ascii_digit())
                || l.strip_prefix("0x")
                    .is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
        });
        if last_numeric || s.parse::<Ipv4Addr>().is_ok() {
            return Err(NbmError::invalid(
                "A host must not be an IP literal, including dotted all-numeric forms (contract §1)",
                fix,
            ));
        }
        Ok(Self(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rules() {
        assert!(RealmSlug::parse("shop").is_ok());
        assert!(RealmSlug::parse("0shop-1").is_ok());
        for s in ["", "-a", "a--b", "ab-", "Shop", "a_b", &"a".repeat(64)] {
            assert!(RealmSlug::parse(s).is_err(), "{s}");
        }
        assert!(RealmSlug::parse(&"a".repeat(63)).is_ok());
        for s in ["platform", "boxmunge", "admin", "system"] {
            assert!(RealmSlug::parse(s).is_err());
            assert!(
                Label::parse(s).is_ok(),
                "reserved names don't apply to labels"
            );
        }
        assert!(Label::parse("a--b").is_err());
    }

    #[test]
    fn role_and_route() {
        assert!(RoleName::parse("admin_2-x").is_ok());
        for s in ["", "1a", "A", &"a".repeat(33)] {
            assert!(RoleName::parse(s).is_err(), "{s}");
        }
        assert!(RouteId::parse("web-admin.v1_x").is_ok());
        for s in ["", "-a", "a b", &"a".repeat(65)] {
            assert!(RouteId::parse(s).is_err(), "{s}");
        }
    }

    #[test]
    fn host_rules() {
        for s in ["a.example", "xn--bcher-kva.example", "a", "a-b.example.com"] {
            assert!(Host::parse(s).is_ok(), "{s}");
        }
        for s in [
            "",
            "A.example",
            "a.example.",
            "*.example",
            "a.example:443",
            "192.0.2.1",
            "1.2.3",
            "0x7f000001",
            "a.0x1",
            "0x",
            "1.0x7f.0.1",
            "300.1.1.1",
            "::1",
            "[::1]",
            "a..b",
            "-a.example",
            "a-.example",
            "ü.example",
            &format!("{}.example", "a".repeat(64)),
        ] {
            assert!(Host::parse(s).is_err(), "{s}");
        }
        assert!(Host::parse(&format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        ))
        .is_err());
        assert!(Host::parse(&format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        ))
        .is_ok());
    }

    #[test]
    fn serde_validates() {
        assert!(serde_json::from_str::<RealmSlug>("\"admin\"").is_err());
        assert_eq!(
            serde_json::to_string(&Host::parse("a.example").unwrap()).unwrap(),
            "\"a.example\""
        );
    }
}

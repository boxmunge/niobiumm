//! Redirect URIs (contract §6.5 `clients[].redirect_uris`).
use crate::error::NbmError;
use crate::names::Host;
use serde::{Deserialize, Serialize};

const RULE: &str = "an absolute https:// URL with a host, no port, userinfo, query or fragment, \
a path starting with `/` without `//`, `\\`, `.` or `..` segments, percent-encoded `.` or `/`, `*` or control characters, \
printable ASCII only, at most 512 characters (contract §6.5)";
const FIX: &str = "Use a plain https URL such as https://app.example.com/auth/callback.";

/// A validated redirect URI.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RedirectUri(String);
string_newtype!(RedirectUri);

fn path_char_ok(c: u8) -> bool {
    // contract: [\x21\x22\x24-\x29\x2b-\x3e\x40-\x5b\x5d-\x7e]
    matches!(c, 0x21 | 0x22 | 0x24..=0x29 | 0x2b..=0x3e | 0x40..=0x5b | 0x5d..=0x7e)
}

impl RedirectUri {
    /// # Errors
    /// `invalid_value` naming the rule that was broken.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let no = |why: &str| {
            NbmError::invalid(
                format!("A redirect URI must be {RULE}; this one {why}"),
                FIX,
            )
        };
        if s.len() > 512 {
            return Err(no("is longer than 512 characters"));
        }
        let rest = s
            .strip_prefix("https://")
            .ok_or_else(|| no("does not start with https://"))?;
        let (host, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => return Err(no("has no path")),
        };
        Host::parse(host).map_err(|e| no(&format!("has an invalid host ({})", e.message)))?;
        if !path.bytes().all(path_char_ok) {
            return Err(no("has a character that isn't allowed (space, control, non-ASCII, `?`, `#`, `\\` or `*`)"));
        }
        if path.contains("//") {
            return Err(no("has `//` in the path"));
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("%2e") || lower.contains("%2f") {
            return Err(no("has a percent-encoded `.` or `/`"));
        }
        if path.split('/').any(|seg| seg == "." || seg == "..") {
            return Err(no("has a `.` or `..` path segment"));
        }
        Ok(Self(s.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_and_bad() {
        for ok in [
            "https://a.example/",
            "https://a.example/cb/x-y_z.html",
            "https://a.example/a@b",
            "https://a.example/a.b/c",
        ] {
            assert!(RedirectUri::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "https://a.example",
            "https://a.example/a b",
            "https://a.example/é",
            "https://a.example/a\u{7}",
            "https://a.example/%2F",
            "https://0x7f000001/cb",
            "https://2130706433/cb",
            "https://a.example/a/..",
            "https://a.example/a/./b",
            "https://a.example/.",
            "https://A.example/cb",
            "https://a.example./cb",
            "HTTPS://a.example/cb",
        ] {
            assert!(RedirectUri::parse(bad).is_err(), "{bad}");
        }
        let long = format!("https://a.example/{}", "a".repeat(512 - 18));
        assert_eq!(long.len(), 512);
        assert!(RedirectUri::parse(&long).is_ok());
        assert!(RedirectUri::parse(&format!("{long}a")).is_err());
    }
}

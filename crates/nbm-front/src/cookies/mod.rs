//! Values protected by the in-memory MAC key: transaction cookies and form tokens, plus the
//! `Origin` check that goes with every form POST (spec §2.3, contract §7).
pub mod form;
pub mod mac;
pub mod txn;

pub use form::{BoundCookie, FormPurpose, FormToken};
pub use mac::MacKey;
pub use txn::{TxnExpect, TxnPayload, TxnPurpose};

use axum::http::header::{COOKIE, ORIGIN};
use axum::http::HeaderMap;
use nbm_types::Host;

/// True when the request carries exactly one `Origin` header and it is byte-for-byte
/// `https://<host>` (no port, no path, no trailing slash).
#[must_use]
pub fn origin_matches(headers: &HeaderMap, host: &Host) -> bool {
    let mut all = headers.get_all(ORIGIN).iter();
    let (Some(origin), None) = (all.next(), all.next()) else {
        return false;
    };
    origin
        .as_bytes()
        .strip_prefix(b"https://")
        .is_some_and(|rest| rest == host.as_str().as_bytes())
}

/// True when a double-quoted region of the header contains a `;`. A proxy that strips gate
/// cookies splits on every `;` and one that honours quotes does not; a header they would read
/// differently is not trusted for any cookie.
fn quote_spans_separator(text: &str) -> bool {
    let mut open = false;
    for b in text.bytes() {
        match b {
            b'"' => open = !open,
            b';' if open => return true,
            _ => {}
        }
    }
    false
}

/// The value of cookie `name` when the request carries it exactly once across all its
/// `Cookie` headers. A repeated name is ambiguous (a sibling subdomain can plant a second copy
/// of a non-`__Host-` cookie) and reads as absent; so does a header that is not UTF-8 or whose
/// quoting hides a `;`.
#[must_use]
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for h in headers.get_all(COOKIE) {
        let Ok(text) = h.to_str() else { return None };
        if quote_spans_separator(text) {
            return None;
        }
        for pair in text.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k == name {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn with(origins: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for o in origins {
            h.append(ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        h
    }

    #[test]
    fn origin_must_equal_https_host() {
        let host = Host::parse("h.example.com").unwrap();
        assert!(origin_matches(&with(&["https://h.example.com"]), &host));
        for bad in [
            "http://h.example.com",
            "https://h.example.com:443",
            "https://h.example.com/",
            "https://H.example.com",
            "https://h.example.com.evil.example",
            "https://evil.example?h.example.com",
            "null",
            "",
        ] {
            assert!(!origin_matches(&with(&[bad]), &host), "{bad}");
        }
        assert!(!origin_matches(
            &with(&["https://h.example.com", "https://h.example.com"]),
            &host
        ));
        assert!(!origin_matches(&HeaderMap::new(), &host));
        let mut raw = HeaderMap::new();
        raw.insert(
            ORIGIN,
            HeaderValue::from_bytes(b"https://h.example.com\xff").unwrap(),
        );
        assert!(!origin_matches(&raw, &host));
    }

    fn cookies(lines: &[&[u8]]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append(COOKIE, HeaderValue::from_bytes(l).unwrap());
        }
        h
    }

    #[test]
    fn cookie_found_only_when_unique() {
        let h = cookies(&[b"a=1; __Host-nbm-authz-shop=v.t", b"b=2"]);
        assert_eq!(cookie(&h, "__Host-nbm-authz-shop"), Some("v.t"));
        assert_eq!(cookie(&h, "b"), Some("2"));
        assert_eq!(cookie(&h, "__Host-nbm-authz-sho"), None);
        assert_eq!(cookie(&cookies(&[b"a=1; a=2"]), "a"), None);
        assert_eq!(cookie(&cookies(&[b"a=1", b"a=1"]), "a"), None);
        assert_eq!(cookie(&cookies(&[b"a=1\xff"]), "a"), None);
        assert_eq!(cookie(&HeaderMap::new(), "a"), None);
    }

    #[test]
    fn cookie_hidden_in_a_quoted_value_is_not_read() {
        for line in [
            &b"a=\"x; __Host-bm-gate=S; z=y\""[..],
            b"a=\"x;__Host-bm-gate=S",
            b"__Host-bm-gate=S; a=\"x;b=1\"",
        ] {
            assert_eq!(cookie(&cookies(&[line]), "__Host-bm-gate"), None);
        }
        // Quotes that never span a separator are ordinary values.
        let h = cookies(&[b"a=\"x\"; __Host-bm-gate=S"]);
        assert_eq!(cookie(&h, "__Host-bm-gate"), Some("S"));
    }
}

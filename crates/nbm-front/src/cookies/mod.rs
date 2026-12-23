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

/// Every gate cookie name starts with this (contract §7).
const GATE_PREFIX: &[u8] = b"__Host-bm-gate";

/// True when a double-quoted region of the request's `Cookie` headers, read as one line joined
/// with `; ` the way a proxy may join them, contains a `;`. A proxy that strips gate cookies
/// splits on every `;` and one that honours quotes does not, so no gate cookie is read from
/// such a request.
fn quote_spans_separator(headers: &HeaderMap) -> bool {
    let mut open = false;
    for h in headers.get_all(COOKIE) {
        if open {
            return true;
        }
        for &b in h.as_bytes() {
            match b {
                b'"' => open = !open,
                b';' if open => return true,
                _ => {}
            }
        }
    }
    false
}

/// The value of cookie `name` when the request carries it exactly once across all its
/// `Cookie` headers. A repeated name is ambiguous (a sibling subdomain can plant a second copy
/// of a non-`__Host-` cookie) and reads as absent; so does a value holding a byte outside
/// visible ASCII, space and tab. Headers are read as bytes, pair by pair: such a byte in
/// another cookie's pair is skipped with it, so it never hides the one asked for. A gate cookie
/// reads as absent when quoting in the `Cookie` headers hides a `;`; other cookies ignore quotes.
#[must_use]
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if name.as_bytes().starts_with(GATE_PREFIX) && quote_spans_separator(headers) {
        return None;
    }
    let mut found: Option<&'a [u8]> = None;
    for h in headers.get_all(COOKIE) {
        for pair in h.as_bytes().split(|b| *b == b';') {
            let pair = pair.trim_ascii();
            let Some(eq) = pair.iter().position(|b| *b == b'=') else {
                continue;
            };
            let (k, v) = pair.split_at(eq);
            if k == name.as_bytes() {
                if found.is_some() {
                    return None;
                }
                found = v.get(1..);
            }
        }
    }
    let value = found?;
    // What `HeaderValue::to_str` accepts: visible ASCII, space and tab.
    if !value
        .iter()
        .all(|b| (0x20..=0x7e).contains(b) || *b == b'\t')
    {
        return None;
    }
    std::str::from_utf8(value).ok()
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
        assert_eq!(cookie(&cookies(&[b"a=1 2"]), "a"), Some("1 2"));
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
        // A quote left open at the end of one header spans the join into the next.
        let h = cookies(&[b"a=\"x", b"__Host-bm-gate-txn=S"]);
        assert_eq!(cookie(&h, "__Host-bm-gate-txn"), None);
        let h = cookies(&[b"__Host-bm-gate=S", b"a=\"x"]);
        assert_eq!(cookie(&h, "__Host-bm-gate"), Some("S"));
    }

    #[test]
    fn stray_quote_never_hides_a_non_gate_cookie() {
        let name = "__Host-nbm-s-shop";
        let apart = cookies(&[b"a=\"x", b"__Host-nbm-s-shop=v.t"]);
        assert_eq!(cookie(&apart, name), Some("v.t"));
        let spanning = cookies(&[b"x=\"y; z=1", b"__Host-nbm-s-shop=v.t"]);
        assert_eq!(cookie(&spanning, name), Some("v.t"));
        let same = cookies(&[b"a=\"x; __Host-nbm-s-shop=v.t"]);
        assert_eq!(cookie(&same, name), Some("v.t"));
    }

    #[test]
    fn non_ascii_pair_never_hides_another_cookie() {
        let name = "__Host-bm-gate";
        let same = cookies(&[b"x=\xc3\xa9; __Host-bm-gate=v.t"]);
        assert_eq!(cookie(&same, name), Some("v.t"));
        let after = cookies(&[b"__Host-bm-gate=v.t; x=\xc3\xa9"]);
        assert_eq!(cookie(&after, name), Some("v.t"));
        let first = cookies(&[b"x=\xc3\xa9", b"__Host-bm-gate=v.t"]);
        assert_eq!(cookie(&first, name), Some("v.t"));
        let second = cookies(&[b"__Host-bm-gate=v.t", b"y=\xff\xfe"]);
        assert_eq!(cookie(&second, name), Some("v.t"));
        // A non-ASCII copy of the asked-for name still counts towards exactly-once.
        let twice = cookies(&[b"__Host-bm-gate=v.t", b"__Host-bm-gate=\xc3\xa9"]);
        assert_eq!(cookie(&twice, name), None);
    }
}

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

/// The ways a cookie parser may read double quotes: a quote may open a quoted region
/// anywhere, or only as the first byte of a value; and a backslash inside one may escape the
/// next byte, or not.
const GRAMMARS: [(bool, bool); 4] = [(false, false), (false, true), (true, false), (true, true)];

/// The request's `Cookie` headers as one line, joined with `; ` the way a proxy may join them.
fn joined(headers: &HeaderMap) -> Vec<u8> {
    let mut line = Vec::new();
    for (i, h) in headers.get_all(COOKIE).iter().enumerate() {
        if i > 0 {
            line.extend_from_slice(b"; ");
        }
        line.extend_from_slice(h.as_bytes());
    }
    line
}

/// Where each gate cookie's pair begins in `line`, splitting on every `;` as front does.
fn gate_pairs(line: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at: usize = 0;
    for pair in line.split(|b| *b == b';') {
        let lead = pair.iter().take_while(|b| b.is_ascii_whitespace()).count();
        if pair.get(lead..).is_some_and(|p| p.starts_with(GATE_PREFIX)) {
            starts.push(at.saturating_add(lead));
        }
        at = at.saturating_add(pair.len()).saturating_add(1);
    }
    starts
}

/// Under one quote grammar, where the pair begins whose quoted region is still open at one of
/// `starts` (ascending, as [`gate_pairs`] gives them), if any. One pass over `line`.
fn open_at(line: &[u8], starts: &[usize], value_start_only: bool, escapes: bool) -> Option<usize> {
    let (mut open, mut escaped, mut in_name, mut value_start) = (false, false, true, false);
    let (mut pair, mut opened_in) = (0, 0);
    let mut next = starts.iter().copied().peekable();
    for (i, &b) in line.iter().enumerate() {
        while next.next_if(|&s| s < i).is_some() {}
        if open && next.peek() == Some(&i) {
            return Some(opened_in);
        }
        if open {
            match b {
                _ if escaped => escaped = false,
                b'\\' if escapes => escaped = true,
                b'"' => open = false,
                _ => {}
            }
            continue;
        }
        match b {
            b';' => (in_name, value_start, pair) = (true, false, i.saturating_add(1)),
            b'=' if in_name => (in_name, value_start) = (false, true),
            b'"' if !value_start_only || value_start => {
                (open, value_start, opened_in) = (true, false, pair);
            }
            b' ' | b'\t' => {}
            _ => value_start = false,
        }
    }
    None
}

/// The longest cookie name [`gate_hider`] reports, in bytes.
const HIDER_NAME_MAX: usize = 64;

/// True when a parser that honours double quotes, in any of [`GRAMMARS`], would read a gate
/// cookie's pair as part of an earlier cookie's value: a quoted region opened before it is
/// still open where it begins. A proxy that strips gate cookies splits on every `;`, so such a
/// pair would be stripped there yet could reach the app inside the earlier value through one
/// that does not. Quoting that opens only after every gate pair never hides one.
#[must_use]
pub fn gate_hidden(headers: &HeaderMap) -> bool {
    gate_hider(headers).is_some()
}

/// When [`gate_hidden`], the name of the cookie whose quoted value is still open at a gate
/// pair: at most its first 64 bytes, escaped to one line, so an owner can find which app sets
/// it. Never any part of a value.
#[must_use]
pub fn gate_hider(headers: &HeaderMap) -> Option<String> {
    let line = joined(headers);
    let starts = gate_pairs(&line);
    if starts.is_empty() {
        return None;
    }
    let at = GRAMMARS.iter().find_map(|&(value_start_only, escapes)| {
        open_at(&line, &starts, value_start_only, escapes)
    })?;
    let pair = line.get(at..).unwrap_or_default();
    let pair = pair.get(pair.iter().take_while(|b| b.is_ascii_whitespace()).count()..)?;
    let name = pair
        .split(|b| matches!(b, b'=' | b';'))
        .next()
        .unwrap_or_default();
    let name = name.get(..HIDER_NAME_MAX).unwrap_or(name);
    Some(nbm_types::logtext::one_line(
        &String::from_utf8_lossy(name),
        HIDER_NAME_MAX,
    ))
}

/// The value of cookie `name` when the request carries it exactly once across all its
/// `Cookie` headers. A repeated name is ambiguous (a sibling subdomain can plant a second copy
/// of a non-`__Host-` cookie) and reads as absent; so does a value holding a byte outside
/// visible ASCII, space and tab. Headers are read as bytes, pair by pair: such a byte in
/// another cookie's pair is skipped with it, so it never hides the one asked for. A gate cookie
/// reads as absent when quoting in the `Cookie` headers hides a gate pair ([`gate_hidden`]);
/// other cookies ignore quotes.
#[must_use]
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    if name.as_bytes().starts_with(GATE_PREFIX) && gate_hidden(headers) {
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

    /// Many short quoted values, each followed by a gate pair, filling twice the largest head:
    /// the check stays a few passes over the line, however many gate pairs it holds.
    #[test]
    fn the_quote_check_is_linear_in_the_cookie_line() {
        let unit = "a=\"abcdefghijklmnopqrstuvwxy\";__Host-bm-gate=1;";
        let line = unit.repeat(64 * 1024 / unit.len());
        let mut h = HeaderMap::new();
        h.append(COOKIE, HeaderValue::from_str(&line).unwrap());
        let start = std::time::Instant::now();
        for _ in 0..3 {
            assert_eq!(gate_hider(&h), None);
        }
        let took = start.elapsed();
        // A linear scan takes milliseconds even in a debug build on a busy machine; one that
        // searches the gate pairs for every quoted byte takes several seconds here.
        assert!(took < std::time::Duration::from_secs(2), "took {took:?}");
    }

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
            // A backslash-escaped quote keeps the region open for a parser honouring escapes.
            b"a=\"\\\"x; __Host-bm-gate=S; z=y\"",
            // A quote in a name opens nothing; one at the start of the value does.
            b"c\"x=\"y; __Host-bm-gate=S; z=w\"",
        ] {
            let h = cookies(&[line]);
            assert!(gate_hidden(&h), "{}", String::from_utf8_lossy(line));
            assert_eq!(cookie(&h, "__Host-bm-gate"), None);
        }
        // Quoting that opens after the gate pair never hides it.
        for line in [
            &b"__Host-bm-gate=S; a=\"x;b=1\""[..],
            b"a=\"x\"; __Host-bm-gate=S; b=\"y\"",
        ] {
            let h = cookies(&[line]);
            assert!(!gate_hidden(&h), "{}", String::from_utf8_lossy(line));
            assert_eq!(cookie(&h, "__Host-bm-gate"), Some("S"));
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
    fn hider_is_the_name_of_the_cookie_whose_quote_is_open() {
        let h = cookies(&[b"a=1; prefs=\"x; __Host-bm-gate=S"]);
        assert_eq!(gate_hider(&h).as_deref(), Some("prefs"));
        let h = cookies(&[b"c\"x=y; __Host-bm-gate=S; z=\"w"]);
        assert_eq!(gate_hider(&h).as_deref(), Some("c\"x"));
        let long = format!("{}=\"v; __Host-bm-gate=S", "n".repeat(100));
        let h = cookies(&[long.as_bytes()]);
        assert_eq!(gate_hider(&h).unwrap(), "n".repeat(64));
        let h = cookies(&[b"a=\"x\"; __Host-bm-gate=S"]);
        assert_eq!(gate_hider(&h), None);
    }

    #[test]
    fn app_cookies_with_balanced_quotes_never_hide_the_gate_cookie() {
        for app in [
            &br#"prefs="{\"a\": 1}""#[..],
            br#"prefs={"a":"b"}"#,
            br#"x="a b""#,
        ] {
            let joined = [app, b"; __Host-bm-gate=S"].concat();
            for h in [cookies(&[&joined]), cookies(&[app, b"__Host-bm-gate=S"])] {
                assert!(!gate_hidden(&h), "{}", String::from_utf8_lossy(app));
                assert_eq!(cookie(&h, "__Host-bm-gate"), Some("S"));
            }
        }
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

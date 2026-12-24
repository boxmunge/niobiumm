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

/// Where a cookie parser may let a double quote open a quoted region.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opens {
    /// Anywhere, a cookie name included.
    Anywhere,
    /// Anywhere in a value, never in a name.
    InValue,
    /// Only as the first byte of a value.
    ValueStart,
}

/// Where a cookie parser may let a backslash escape the byte after it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Escapes {
    Nowhere,
    InRegion,
    Everywhere,
}

/// Where a cookie parser may end a cookie, and how it takes one with no `=`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Splits {
    /// At every `;` outside a quoted region; a cookie with no `=` is a value.
    Semicolon,
    /// Also at every `,` outside a quoted region (the older cookie grammar); a cookie with
    /// no `=` is a value.
    Comma,
    /// As [`Self::Comma`], but a cookie with no `=` is a name, so no quote in it opens a
    /// region under the value readings.
    CommaNamed,
}

/// The ways of ending cookies each of [`READINGS`] is taken with.
const SPLITS: [Splits; 3] = [Splits::Semicolon, Splits::Comma, Splits::CommaNamed];

/// Every way of reading double quotes front allows for: each place a quote may open a region
/// with each place a backslash may escape, each with every one of [`SPLITS`]. Under the value
/// readings a pair with no `=` is a value (how a browser sends a cookie with no name) unless
/// the split says otherwise. [`Opens::Anywhere`] comes first, so the cookie [`gate_hider`]
/// reports is the earliest one any reading finds.
const READINGS: [(Opens, Escapes); 9] = [
    (Opens::Anywhere, Escapes::Nowhere),
    (Opens::Anywhere, Escapes::InRegion),
    (Opens::Anywhere, Escapes::Everywhere),
    (Opens::InValue, Escapes::Nowhere),
    (Opens::InValue, Escapes::InRegion),
    (Opens::InValue, Escapes::Everywhere),
    (Opens::ValueStart, Escapes::Nowhere),
    (Opens::ValueStart, Escapes::InRegion),
    (Opens::ValueStart, Escapes::Everywhere),
];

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

/// Whether the pair starting at `at` holds a name: an `=` before its next `;` (or `,` when
/// `commas` end cookies). A pair without one is read as a value from its first byte. Under a
/// reading where a backslash escapes everywhere, an escaped `;` or `=` neither ends the pair
/// nor names it.
fn has_name(line: &[u8], at: usize, escapes: Escapes, commas: bool) -> bool {
    let mut escaped = false;
    for &b in line.get(at..).unwrap_or_default() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if escapes == Escapes::Everywhere => escaped = true,
            b';' => return false,
            b',' if commas => return false,
            b'=' => return true,
            _ => {}
        }
    }
    false
}

/// Where the first pair before the last of `starts` begins whose quoting parsers may read in
/// ways [`READINGS`] does not cover: a pair holding a double quote that has no `=` outside a
/// backslash escape (a parser may take its text as a name, or skip it). Such a pair is
/// refused rather than read every way.
fn ambiguous_at(line: &[u8], starts: &[usize]) -> Option<usize> {
    let last = *starts.last()?;
    let named = |pair: &[u8]| {
        pair.first() == Some(&b'=')
            || pair
                .windows(2)
                .any(|w| matches!(w, [p, b'='] if *p != b'\\'))
    };
    let mut at: usize = 0;
    for pair in line.split(|b| *b == b';') {
        if at >= last {
            break;
        }
        if pair.contains(&b'"') && !named(pair) {
            return Some(at);
        }
        at = at.saturating_add(pair.len()).saturating_add(1);
    }
    None
}

/// Under one reading, where the pair (split on `;`) begins whose quoted region is still open
/// at one of `starts` (ascending, as [`gate_pairs`] gives them), if any; a pair that an
/// escaped `;` carries on into the gate pair counts as open too. One pass over `line`, plus
/// one look ahead over each cookie for its `=`.
fn open_at(
    line: &[u8],
    starts: &[usize],
    (opens, escapes): (Opens, Escapes),
    splits: Splits,
) -> Option<usize> {
    let (mut open, mut escaped) = (false, false);
    let (mut pair, mut opened_in) = (0, 0);
    // An escaped `;` outside a region: the pair it would have ended goes on.
    let mut carried: Option<usize> = None;
    let commas = splits != Splits::Semicolon;
    let begin = |at: usize| match has_name(line, at, escapes, commas) {
        true => (true, false),
        false if splits == Splits::CommaNamed => (true, false),
        false => (false, true),
    };
    let (mut in_name, mut value_start) = begin(0);
    let mut next = starts.iter().copied().peekable();
    for (i, &b) in line.iter().enumerate() {
        while next.next_if(|&s| s < i).is_some() {}
        if next.peek() == Some(&i) {
            if open {
                return Some(opened_in);
            }
            if let Some(p) = carried {
                return Some(p);
            }
        }
        if escaped {
            escaped = false;
            if !open {
                value_start = false;
                if b == b';' {
                    carried = Some(pair);
                }
            }
            continue;
        }
        if open {
            match b {
                b'\\' if escapes != Escapes::Nowhere => escaped = true,
                b'"' => open = false,
                _ => {}
            }
            continue;
        }
        let quote_opens = match opens {
            Opens::Anywhere => true,
            Opens::InValue => !in_name,
            Opens::ValueStart => value_start,
        };
        match b {
            b'\\' if escapes == Escapes::Everywhere => (escaped, value_start) = (true, false),
            b';' => {
                pair = i.saturating_add(1);
                carried = None;
                (in_name, value_start) = begin(pair);
            }
            b',' if commas => (in_name, value_start) = begin(i.saturating_add(1)),
            b'=' if in_name => (in_name, value_start) = (false, true),
            b'"' if quote_opens => (open, value_start, opened_in) = (true, false, pair),
            b' ' | b'\t' => {}
            _ => value_start = false,
        }
    }
    None
}

/// What [`gate_hider`] reports for a pair with no `=`: its text is a value, never a name.
const NAMELESS: &str = "(a cookie with no name)";

/// The longest cookie name [`gate_hider`] reports, in bytes.
const HIDER_NAME_MAX: usize = 64;

/// True when a parser that honours double quotes, in any of [`READINGS`], would read a gate
/// cookie's pair as part of an earlier cookie's value: a quoted region opened before it is
/// still open where it begins; or when an earlier pair's quoting is ambiguous
/// ([`ambiguous_at`]). A proxy that strips gate cookies splits on every `;`, so such a
/// pair would be stripped there yet could reach the app inside the earlier value through one
/// that does not. Quoting that opens only after every gate pair never hides one.
#[must_use]
pub fn gate_hidden(headers: &HeaderMap) -> bool {
    gate_hider(headers).is_some()
}

/// When [`gate_hidden`], the name of the cookie whose quoted value is still open at a gate
/// pair: at most its first 64 bytes, escaped to one line, so an owner can find which app sets
/// it; [`NAMELESS`] for a pair with no `=`. Never any part of a value.
#[must_use]
pub fn gate_hider(headers: &HeaderMap) -> Option<String> {
    let line = joined(headers);
    let starts = gate_pairs(&line);
    if starts.is_empty() {
        return None;
    }
    let at = SPLITS
        .iter()
        .find_map(|&splits| {
            READINGS
                .iter()
                .find_map(|&reading| open_at(&line, &starts, reading, splits))
        })
        .or_else(|| ambiguous_at(&line, &starts))?;
    let pair = line.get(at..).unwrap_or_default();
    let pair = pair.get(pair.iter().take_while(|b| b.is_ascii_whitespace()).count()..)?;
    let end = pair.iter().position(|b| matches!(b, b'=' | b';'));
    let Some(name) = end
        .filter(|&e| pair.get(e) == Some(&b'='))
        .and_then(|e| pair.get(..e))
    else {
        return Some(NAMELESS.to_owned());
    };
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
            // Quotes honoured in values only: the quote in the name is not counted, the one
            // in the middle of the next value opens.
            b"c\"x=1; a=y\"z; __Host-bm-gate=S",
            // A pair with no `=` is a value, whose leading quote opens.
            b"a=p\"q; \"x; __Host-bm-gate=S",
            // A backslash outside a quoted region escapes the quote after it.
            b"a=\\\"x\"; __Host-bm-gate=S; b=\"q",
            // ... and so does one before a `;`, which then ends nothing.
            b"a=x\\;__Host-bm-gate=S",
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

    /// Under a reading where a backslash escapes everywhere, an escaped `;` neither ends a
    /// pair nor its look-ahead for `=`: the quote in that pair's name opens nothing.
    #[test]
    fn an_escaped_separator_does_not_end_the_look_ahead_for_a_name() {
        let line = b"a\"\\;b=c; d=e\"f; __Host-bm-gate=S";
        let starts = gate_pairs(line);
        assert_eq!(
            open_at(
                line,
                &starts,
                (Opens::InValue, Escapes::Everywhere),
                Splits::Semicolon
            ),
            Some(8)
        );
    }

    /// Quoting whose reading depends on how a parser takes a pair with no `=`, or on whether
    /// it splits cookies on `,`, is refused before any gate pair when some way of reading it
    /// leaves a quoted region open at the gate pair.
    #[test]
    fn quoting_that_parsers_may_read_differently_hides_the_gate_cookie() {
        for (line, hider) in [
            (&b"a\"\\;b=c; d=e\"f; __Host-bm-gate=S"[..], "d"),
            (b"n\"m; a=y\"z; __Host-bm-gate=S", "a"),
            (b"\"n; a=\"y; __Host-bm-gate=S; z=w\"", "a"),
            (b"a=p\"q,b=\"x; __Host-bm-gate=S; z=w\"", "a"),
            (b"x=1,\"n; a=\"y; __Host-bm-gate=S", "a"),
            (b"x\\=y\"z; a=b\"c; __Host-bm-gate=S", "a"),
        ] {
            let h = cookies(&[line]);
            assert_eq!(
                gate_hider(&h).as_deref(),
                Some(hider),
                "{}",
                String::from_utf8_lossy(line)
            );
            assert_eq!(cookie(&h, "__Host-bm-gate"), None);
        }
        // After the last gate pair, or without a quote, neither matters; nor does raw JSON
        // whose quotes close within its own cookie however it is split.
        for line in [
            &b"__Host-bm-gate=S; n\"m; a=p\"q,b=\"x"[..],
            b"a=1,2; nameless; __Host-bm-gate=S",
            b"prefs={\"a\":1,\"b\":2}; __Host-bm-gate=S",
            b"prefs=[\"x\",\"y\"]; c={\"k\":\"v,w\"}; __Host-bm-gate=S; d=\"e",
        ] {
            let h = cookies(&[line]);
            assert_eq!(gate_hider(&h), None, "{}", String::from_utf8_lossy(line));
            assert_eq!(cookie(&h, "__Host-bm-gate"), Some("S"));
        }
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
    fn hider_of_a_cookie_with_no_name_reports_no_value() {
        let h = cookies(&[b"secretpart\"xyz; __Host-bm-gate=S"]);
        assert_eq!(gate_hider(&h).as_deref(), Some(NAMELESS));
        let h = cookies(&[b"a=1; secretpart\"xyz"]);
        assert_eq!(gate_hider(&h), None);
    }

    #[test]
    fn app_cookies_with_balanced_quotes_never_hide_the_gate_cookie() {
        for app in [
            &br#"prefs="{\"a\": 1}""#[..],
            br#"prefs={"a":"b"}"#,
            br#"x="a b""#,
            // Python's cookie quoting: octal escapes inside a quoted value.
            br#"messages="abc\054def\"q\"""#,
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

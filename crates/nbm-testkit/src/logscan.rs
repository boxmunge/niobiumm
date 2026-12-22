//! The log scan: no log, audit row or journal line a test run produces may hold a secret.
//! Findings name the source and the kind of leak, never the leaked text.

/// Secret prefixes: client secret, refresh token, access code, invite, enrolment.
const PREFIXES: [&str; 5] = ["nbmcs_", "nbmrt_", "nbmac_", "nbmiv_", "nbmen_"];
/// Shorter noted secrets would match by chance.
const MIN_SECRET: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub source: String,
    pub what: String,
}

fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn run_len(b: &[u8]) -> usize {
    b.iter().take_while(|c| is_b64url(**c)).count()
}

/// Whether `text` holds a compact JWS: `eyJ`, base64url, `.eyJ`, base64url, `.`.
fn has_jws(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(pos) = text.get(from..).and_then(|t| t.find("eyJ")) {
        let start = from + pos;
        from = start + 3;
        let Some(rest) = bytes.get(start..) else {
            return false;
        };
        let header = run_len(rest);
        let Some(after) = rest.get(header..) else {
            continue;
        };
        let Some(payload) = after.strip_prefix(b".eyJ") else {
            continue;
        };
        if payload.get(run_len(payload)) == Some(&b'.') {
            return true;
        }
    }
    false
}

/// Scans each `(source, text)` for secret prefixes, a compact JWS and any of `secrets`
/// (those shorter than 8 characters are ignored).
#[must_use]
pub fn scan(texts: &[(String, String)], secrets: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (source, text) in texts {
        let mut hit = |what: String| {
            out.push(Finding {
                source: source.clone(),
                what,
            });
        };
        for p in PREFIXES {
            if text.contains(p) {
                hit(format!("secret prefix {p}"));
            }
        }
        if has_jws(text) {
            hit("compact JWS".to_owned());
        }
        for (i, s) in secrets.iter().enumerate() {
            if s.len() >= MIN_SECRET && text.contains(s.as_str()) {
                hit(format!("noted secret #{i}"));
            }
        }
    }
    out
}

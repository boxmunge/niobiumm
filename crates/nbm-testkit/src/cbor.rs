//! The few CBOR shapes a WebAuthn authenticator emits: definite-length maps, byte and text
//! strings, and small integers.

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if let Ok(b) = u8::try_from(n) {
        if b < 24 {
            out.push(m | b);
        } else {
            out.extend([m | 24, b]);
        }
    } else if let Ok(w) = u16::try_from(n) {
        out.push(m | 25);
        out.extend(w.to_be_bytes());
    } else {
        out.push(m | 26);
        out.extend(u32::try_from(n).expect("lengths fit u32").to_be_bytes());
    }
}

/// Appends an integer (major type 0 or 1).
pub fn int(out: &mut Vec<u8>, n: i64) {
    match u64::try_from(n) {
        Ok(u) => head(out, 0, u),
        Err(_) => head(out, 1, u64::try_from(-1 - n).expect("negative")),
    }
}

/// Appends a byte string.
pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
    head(out, 2, u64::try_from(b.len()).expect("len"));
    out.extend(b);
}

/// Appends a text string.
pub fn text(out: &mut Vec<u8>, s: &str) {
    head(out, 3, u64::try_from(s.len()).expect("len"));
    out.extend(s.as_bytes());
}

/// Appends a map header for `n` entries.
pub fn map(out: &mut Vec<u8>, n: u64) {
    head(out, 5, n);
}

/// COSE_Key for an ES256 public key: kty 2, alg -7, crv 1, x, y.
pub fn cose_es256(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    map(&mut o, 5);
    int(&mut o, 1);
    int(&mut o, 2);
    int(&mut o, 3);
    int(&mut o, -7);
    int(&mut o, -1);
    int(&mut o, 1);
    int(&mut o, -2);
    bytes(&mut o, x);
    int(&mut o, -3);
    bytes(&mut o, y);
    o
}

/// Attestation object with format `none` and an empty statement.
pub fn attestation_none(auth_data: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    map(&mut o, 3);
    text(&mut o, "fmt");
    text(&mut o, "none");
    text(&mut o, "attStmt");
    map(&mut o, 0);
    text(&mut o, "authData");
    bytes(&mut o, auth_data);
    o
}

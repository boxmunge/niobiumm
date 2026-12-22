#![no_main]
//! The JWS parser and verifier (spec §18.3, JWS). Byte 0 mod 4 is the mode:
//! 0 raw token text; 1 `typ 0x00 payload` signed by `sign_compact`; 2 `header 0x00 payload`
//! signed by the target, reaching post-signature header parsing; 3 a JWK.
use std::sync::OnceLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{split2, timed};
use nbm_jws::{sign_compact, thumbprint, verify_compact, PublicJwk, SigningKey};
use p256::ecdsa::signature::Signer;

/// The fixed test scalar (`nbm-jws/tests/vectors.rs`).
const SCALAR: [u8; 32] = [7u8; 32];
const TYPS: [&str; 2] = ["at+jwt", "JWT"];

struct Keys {
    key: SigningKey,
    raw: p256::ecdsa::SigningKey,
    public: PublicJwk,
    /// A `JWT` token over `{}` signed by `key`.
    token: String,
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let key =
            SigningKey::from_scalar_bytes(&SCALAR).unwrap_or_else(|e| panic!("fixture: {e:?}"));
        let raw = p256::ecdsa::SigningKey::from_slice(&SCALAR)
            .unwrap_or_else(|e| panic!("fixture: {e:?}"));
        let public = key.public_jwk();
        let token = sign_compact(&key, "JWT", b"{}");
        Keys {
            key,
            raw,
            public,
            token,
        }
    })
}

fn header_mode(k: &Keys, header: &[u8], payload: &[u8]) {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let sig: p256::ecdsa::Signature = k.raw.sign(input.as_bytes());
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    for typ in TYPS {
        if let Ok(p) = verify_compact(&token, std::slice::from_ref(&k.public), typ) {
            assert_eq!(p, payload, "verified payload differs");
            let h: serde_json::Value = serde_json::from_slice(header)
                .unwrap_or_else(|e| panic!("accepted a non-JSON header: {e}"));
            let m = h
                .as_object()
                .unwrap_or_else(|| panic!("accepted a non-object header"));
            assert_eq!(m.len(), 3, "accepted header {h}");
            assert_eq!(
                m.get("alg").and_then(|v| v.as_str()),
                Some("ES256"),
                "accepted header {h}"
            );
            assert_eq!(
                m.get("kid").and_then(|v| v.as_str()),
                Some(k.public.kid.as_str()),
                "accepted header {h}"
            );
            assert_eq!(
                m.get("typ").and_then(|v| v.as_str()),
                Some(typ),
                "accepted header {h}"
            );
        }
    }
}

fuzz_target!(
    init: {
        keys();
    },
    |data: &[u8]| {
        let Some((&mode, rest)) = data.split_first() else { return };
        let k = keys();
        let public = std::slice::from_ref(&k.public);
        timed(|| match mode % 4 {
            0 => {
                let Ok(s) = std::str::from_utf8(rest) else { return };
                for typ in TYPS {
                    let _ = verify_compact(s, public, typ);
                }
            }
            1 => {
                let (typ, payload) = split2(rest);
                // `sign_compact` takes any `&str` typ; non-UTF-8 can't be a typ at all.
                let Ok(typ) = std::str::from_utf8(typ) else { return };
                let t = sign_compact(&k.key, typ, payload);
                match verify_compact(&t, public, typ) {
                    Ok(p) => assert_eq!(p, payload, "round trip changed the payload"),
                    Err(e) => panic!("a token sign_compact made does not verify: {e:?}"),
                }
            }
            2 => {
                let (header, payload) = split2(rest);
                header_mode(k, header, payload);
            }
            _ => {
                let Ok(j) = serde_json::from_slice::<PublicJwk>(rest) else { return };
                assert_eq!(thumbprint(&j).len(), 43);
                if verify_compact(&k.token, std::slice::from_ref(&j), "JWT").is_ok() {
                    assert!(
                        j.kid == k.public.kid && j.x == k.public.x && j.y == k.public.y,
                        "a token verified under another key: {j:?}"
                    );
                }
            }
        });
    }
);

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use nbm_jws::{
    sign_compact, thumbprint, verify_compact, verify_compact_any_typ, JwsError, PublicJwk,
    SigningKey,
};
use p256::pkcs8::EncodePrivateKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SCALAR: [u8; 32] = [7u8; 32];

// RFC 7515 §A.3.
const A3_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const A3_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
const A3_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

fn jwk_from(x: &str, y: &str) -> PublicJwk {
    let mut jwk = PublicJwk {
        kty: "EC".into(),
        crv: "P-256".into(),
        x: x.into(),
        y: y.into(),
        kid: String::new(),
        alg: "ES256".into(),
        use_: "sig".into(),
    };
    jwk.kid = thumbprint(&jwk);
    jwk
}

fn key() -> SigningKey {
    SigningKey::from_scalar_bytes(&SCALAR).unwrap()
}

fn parts(token: &str) -> Vec<String> {
    token.split('.').map(str::to_owned).collect()
}

fn enc_json(v: &Value) -> String {
    B64.encode(v.to_string())
}

#[test]
fn rfc7515_a3_es256_verifies() {
    let jwk = jwk_from(A3_X, A3_Y);
    let payload = verify_compact_any_typ(A3_TOKEN, &jwk).unwrap();
    assert!(payload.starts_with(b"{\"iss\":\"joe\""));
    // Tampered payload must fail.
    let mut p = parts(A3_TOKEN);
    p[1] = B64.encode(b"{\"iss\":\"eve\"}");
    assert_eq!(
        verify_compact_any_typ(&p.join("."), &jwk),
        Err(JwsError::BadSignature)
    );
    // The strict verifier refuses the alg-only header.
    assert!(matches!(
        verify_compact(A3_TOKEN, &[jwk], "JWT"),
        Err(JwsError::Malformed(_))
    ));
}

#[test]
fn thumbprint_matches_literal_input_and_is_stable() {
    let jwk = jwk_from(A3_X, A3_Y);
    let literal = format!(r#"{{"crv":"P-256","kty":"EC","x":"{A3_X}","y":"{A3_Y}"}}"#);
    assert_eq!(
        thumbprint(&jwk),
        B64.encode(Sha256::digest(literal.as_bytes()))
    );
    assert_eq!(jwk.kid, thumbprint(&jwk));
    assert_eq!(key().public_jwk().kid, thumbprint(&key().public_jwk()));
}

#[test]
fn rfc7638_thumbprint_vector() {
    // RFC 7638 §3.1 is RSA; cross-check the P-256 thumbprint against jsonwebtoken.
    let jwk = key().public_jwk();
    let theirs: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(serde_json::to_value(&jwk).unwrap()).unwrap();
    let expected = theirs
        .thumbprint(jsonwebtoken::jwk::ThumbprintHash::SHA256)
        .unwrap();
    assert_eq!(thumbprint(&jwk), expected);
    // Fixed vector, as computed by jsonwebtoken for this scalar.
    assert_eq!(
        thumbprint(&jwk),
        "gWjt7nmB1udyFpLYVp0SxJnI8lJEvl7q8AFYZRqnGV8"
    );
}

#[test]
fn public_jwk_serialises_contract_shape() {
    let v = serde_json::to_value(key().public_jwk()).unwrap();
    assert_eq!(v["kty"], "EC");
    assert_eq!(v["crv"], "P-256");
    assert_eq!(v["alg"], "ES256");
    assert_eq!(v["use"], "sig");
    assert!(v.get("use_").is_none());
}

#[test]
fn own_roundtrip_and_header_is_exact() {
    let k = key();
    let token = sign_compact(&k, "at+jwt", br#"{"sub":"u1"}"#);
    let p = parts(&token);
    assert_eq!(p.len(), 3);
    let header = String::from_utf8(B64.decode(&p[0]).unwrap()).unwrap();
    assert_eq!(
        header,
        format!(
            r#"{{"alg":"ES256","kid":"{}","typ":"at+jwt"}}"#,
            k.public_jwk().kid
        )
    );
    assert_eq!(B64.decode(&p[2]).unwrap().len(), 64);
    let out = verify_compact(&token, &[k.public_jwk()], "at+jwt").unwrap();
    assert_eq!(out, br#"{"sub":"u1"}"#);
}

#[test]
fn generate_makes_distinct_working_keys() {
    let a = SigningKey::generate(&mut rand::rng()).unwrap();
    let b = SigningKey::generate(&mut rand::rng()).unwrap();
    assert_ne!(a.public_jwk().kid, b.public_jwk().kid);
    let t = sign_compact(&a, "JWT", b"{}");
    assert!(verify_compact(&t, &[b.public_jwk(), a.public_jwk()], "JWT").is_ok());
}

#[test]
fn signing_key_is_zeroize_on_drop() {
    fn assert_zod<T: zeroize::ZeroizeOnDrop>() {}
    assert_zod::<SigningKey>();
    assert!(SigningKey::from_scalar_bytes(&[0u8; 32]).is_err());
}

#[test]
fn cross_check_with_jsonwebtoken() {
    let k = key();
    let jwk = k.public_jwk();

    // Ours -> theirs.
    let token = sign_compact(&k, "JWT", br#"{"sub":"u1"}"#);
    let mut val = Validation::new(Algorithm::ES256);
    val.required_spec_claims.clear();
    val.validate_exp = false;
    let dk = DecodingKey::from_ec_components(&jwk.x, &jwk.y).unwrap();
    let data = jsonwebtoken::decode::<Value>(&token, &dk, &val).unwrap();
    assert_eq!(data.claims["sub"], "u1");
    assert_eq!(data.header.kid.as_deref(), Some(jwk.kid.as_str()));

    // Theirs -> ours.
    let der = p256::SecretKey::from_bytes(&SCALAR.into())
        .unwrap()
        .to_pkcs8_der()
        .unwrap();
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some(jwk.kid.clone());
    h.typ = Some("JWT".into());
    let theirs = jsonwebtoken::encode(
        &h,
        &json!({"sub":"u2"}),
        &EncodingKey::from_ec_der(der.as_bytes()),
    )
    .unwrap();
    let out = verify_compact(&theirs, &[jwk], "JWT").unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&out).unwrap()["sub"], "u2");
}

fn forged(header: Value, k: &SigningKey) -> String {
    // Valid ES256 signature over an arbitrary header, to isolate header rules.
    let input = format!("{}.{}", enc_json(&header), B64.encode(b"{}"));
    let sig: p256::ecdsa::Signature = k.sign_for_test(input.as_bytes());
    format!("{input}.{}", B64.encode(sig.to_bytes()))
}

trait SignForTest {
    fn sign_for_test(&self, msg: &[u8]) -> p256::ecdsa::Signature;
}
impl SignForTest for SigningKey {
    fn sign_for_test(&self, msg: &[u8]) -> p256::ecdsa::Signature {
        use p256::ecdsa::signature::Signer;
        p256::ecdsa::SigningKey::from_bytes(&SCALAR.into())
            .unwrap()
            .sign(msg)
    }
}

#[test]
fn alg_none_refused() {
    let k = key();
    let kid = k.public_jwk().kid;
    let t = format!(
        "{}.{}.",
        enc_json(&json!({"alg":"none","kid":kid,"typ":"JWT"})),
        B64.encode(b"{}")
    );
    assert_eq!(
        verify_compact(&t, &[k.public_jwk()], "JWT"),
        Err(JwsError::UnsupportedAlg)
    );
    let bare = format!(
        "{}.{}.",
        enc_json(&json!({"alg":"none"})),
        B64.encode(b"{}")
    );
    assert!(verify_compact(&bare, &[k.public_jwk()], "JWT").is_err());
}

#[test]
fn hs256_refused() {
    let k = key();
    let kid = k.public_jwk().kid;
    let t = forged(json!({"alg":"HS256","kid":kid,"typ":"JWT"}), &k);
    assert_eq!(
        verify_compact(&t, &[k.public_jwk()], "JWT"),
        Err(JwsError::UnsupportedAlg)
    );
}

#[test]
fn unknown_kid_refused() {
    let k = key();
    let other = SigningKey::generate(&mut rand::rng()).unwrap();
    let t = sign_compact(&k, "JWT", b"{}");
    assert_eq!(
        verify_compact(&t, &[other.public_jwk()], "JWT"),
        Err(JwsError::UnknownKid)
    );
    assert_eq!(verify_compact(&t, &[], "JWT"), Err(JwsError::UnknownKid));
}

#[test]
fn typ_mismatch_refused() {
    let k = key();
    let t = sign_compact(&k, "at+jwt", b"{}");
    assert_eq!(
        verify_compact(&t, &[k.public_jwk()], "JWT"),
        Err(JwsError::TypMismatch)
    );
}

#[test]
fn strict_header_refuses_extra_missing_and_duplicate_members() {
    let k = key();
    let kid = k.public_jwk().kid;
    let keys = [k.public_jwk()];
    for h in [
        json!({"alg":"ES256","kid":kid,"typ":"JWT","jku":"https://example.com/x"}),
        json!({"alg":"ES256","typ":"JWT"}),
        json!({"alg":"ES256","kid":kid}),
        json!(["ES256", kid, "JWT"]),
        json!({"alg":"ES256","kid":kid,"typ":5}),
        json!({"alg":["ES256"],"kid":kid,"typ":"JWT"}),
    ] {
        assert!(matches!(
            verify_compact(&forged(h, &k), &keys, "JWT"),
            Err(JwsError::Malformed(_))
        ));
    }
    let dup = format!(r#"{{"alg":"ES256","kid":"{kid}","typ":"JWT","typ":"JWT"}}"#);
    let input = format!("{}.{}", B64.encode(dup), B64.encode(b"{}"));
    let sig = k.sign_for_test(input.as_bytes());
    let t = format!("{input}.{}", B64.encode(sig.to_bytes()));
    assert!(matches!(
        verify_compact(&t, &keys, "JWT"),
        Err(JwsError::Malformed(_))
    ));
}

#[test]
fn trailing_garbage_and_bad_encoding_refused() {
    let k = key();
    let keys = [k.public_jwk()];
    let t = sign_compact(&k, "JWT", b"{}");
    for bad in [
        format!("{t}.x"),
        format!("{t}="),
        format!("{t} "),
        format!("{t}\n"),
        t.rsplit_once('.').unwrap().0.to_owned(),
        t.replacen('.', "", 1),
        String::new(),
        "..".into(),
    ] {
        assert!(
            verify_compact(&bad, &keys, "JWT").is_err(),
            "accepted {bad:?}"
        );
    }
    // Padded base64url in a segment.
    let p = parts(&t);
    let padded = format!("{}=.{}.{}", p[0], p[1], p[2]);
    assert!(verify_compact(&padded, &keys, "JWT").is_err());
    // Wrong signature length: DER-ish / short.
    let short = format!("{}.{}.{}", p[0], p[1], B64.encode([1u8; 63]));
    assert!(matches!(
        verify_compact(&short, &keys, "JWT"),
        Err(JwsError::Malformed(_))
    ));
}

#[test]
fn tampered_payload_and_wrong_key_refused() {
    let k = key();
    let t = sign_compact(&k, "JWT", br#"{"sub":"u1"}"#);
    let mut p = parts(&t);
    p[1] = B64.encode(br#"{"sub":"admin"}"#);
    assert_eq!(
        verify_compact(&p.join("."), &[k.public_jwk()], "JWT"),
        Err(JwsError::BadSignature)
    );
    // A key sharing the kid but different material must not verify.
    let mut imposter = SigningKey::generate(&mut rand::rng()).unwrap().public_jwk();
    imposter.kid = k.public_jwk().kid;
    assert_eq!(
        verify_compact(&t, &[imposter], "JWT"),
        Err(JwsError::BadSignature)
    );
}

#[test]
fn bad_public_jwk_refused() {
    let k = key();
    let t = sign_compact(&k, "JWT", b"{}");
    let mut j = k.public_jwk();
    j.crv = "P-384".into();
    assert!(matches!(
        verify_compact(&t, &[j], "JWT"),
        Err(JwsError::InvalidKey(_))
    ));
    let mut j = k.public_jwk();
    j.y = B64.encode([1u8; 32]); // not on curve
    assert!(matches!(
        verify_compact(&t, &[j], "JWT"),
        Err(JwsError::InvalidKey(_))
    ));
}

#[test]
fn high_s_signature_is_accepted() {
    // Documented behaviour: p256 does not reject high-S, neither do we. Pinned so
    // a library bump cannot change it silently.
    let k = key();
    let t = sign_compact(&k, "JWT", b"{}");
    let p = parts(&t);
    let sig = p256::ecdsa::Signature::from_slice(&B64.decode(&p[2]).unwrap()).unwrap();
    let (r, s) = sig.split_scalars();
    let high = p256::ecdsa::Signature::from_scalars(r, -*s).unwrap();
    assert_ne!(high.to_bytes(), sig.to_bytes());
    let input = format!("{}.{}", p[0], p[1]);
    let out = verify_compact(
        &format!("{input}.{}", B64.encode(high.to_bytes())),
        &[k.public_jwk()],
        "JWT",
    );
    assert!(out.is_ok(), "high-S must be accepted: {out:?}");
}

#[test]
fn public_jwk_deserialisation_validates_coordinates() {
    let good = serde_json::to_value(key().public_jwk()).unwrap();
    assert!(serde_json::from_value::<PublicJwk>(good.clone()).is_ok());
    for bad_x in ["AAAA", "a\"b", ""] {
        let mut v = good.clone();
        v["x"] = json!(bad_x);
        assert!(
            serde_json::from_value::<PublicJwk>(v).is_err(),
            "accepted {bad_x:?}"
        );
    }
    let mut v = good;
    v["extra"] = json!(1);
    assert!(serde_json::from_value::<PublicJwk>(v).is_err());
}

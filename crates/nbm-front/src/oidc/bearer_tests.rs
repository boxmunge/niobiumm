//! The token-confusion row of spec §18.2, R07 core, R09 (validation and overlap) and R19 for
//! bearer tokens and ID-token hints. Real tokens come from a code exchange on the `Shop`
//! fixture; forged ones are signed with keys installed in the realm configuration. Every
//! refused token is also refused by the independent `jsonwebtoken` cross-check, except the
//! other-realm case, which needs a realm context the cross-check does not have.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::{verify_access, verify_id_hint, AccessClaims, Expiry, HintClaims, Invalid, MAX_TOKEN};
use crate::oidc::harness::{cross_check, forge, forge_raw, install_key, verify_jws};
use crate::oidc::shop::{shop, Shop};
use crate::realm_ctx::RealmCtx;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use nbm_jws::SigningKey;
use nbm_store::{write_config, ClientKind, KeyState};
use nbm_types::{canonical_json, Clock, Ulid};
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::Arc;

const AT: &str = "at+jwt";
const ID: &str = "JWT";
const OTHER_ISS: &str = "https://auth.example.com/r/other";

/// A shop with one real token pair (`openid profile`), their claims, and a `next` key to
/// forge with.
struct Kit {
    s: Shop,
    at: String,
    id: String,
    access: Value,
    idc: Value,
    key: SigningKey,
}

async fn kit() -> Kit {
    let mut s = shop().await;
    let code = s.code("openid profile").await;
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let at = v["access_token"].as_str().unwrap().to_owned();
    let id = v["id_token"].as_str().unwrap().to_owned();
    let access = verify_jws(&s.front, &at, AT);
    let idc = verify_jws(&s.front, &id, ID);
    let key = install_key(&s.front, KeyState::Next);
    Kit {
        s,
        at,
        id,
        access,
        idc,
        key,
    }
}

impl Kit {
    fn now(&self) -> i64 {
        self.s.front.clock.now()
    }

    async fn realm(&self) -> RealmCtx {
        self.s.front.realm().await
    }

    async fn access(&self, token: &str, expiry: Expiry) -> Result<AccessClaims, Invalid> {
        verify_access(&self.realm().await, token, self.now(), expiry)
    }

    async fn hint(&self, token: &str) -> Result<HintClaims, Invalid> {
        verify_id_hint(&self.realm().await, token)
    }

    /// `token` is refused as an access token for `why`, and by the cross-check.
    async fn refused(&self, token: &str, why: &'static str) {
        assert_eq!(
            self.access(token, Expiry::Enforce).await.unwrap_err(),
            Invalid(why)
        );
        assert!(cross_check(&self.s.front, token, AT).is_err(), "{why}");
    }

    /// `token` is refused as an ID-token hint for `why`, and by the cross-check.
    async fn hint_refused(&self, token: &str, why: &'static str) {
        assert_eq!(self.hint(token).await.unwrap_err(), Invalid(why));
        assert!(cross_check(&self.s.front, token, ID).is_err(), "{why}");
    }

    /// The real access claims with `edit` applied, signed by the `next` key.
    fn forged(&self, edit: impl FnOnce(&mut Value)) -> String {
        let mut c = self.access.clone();
        edit(&mut c);
        forge(&self.key, AT, &c)
    }

    /// The real ID-token claims with `edit` applied, signed by the `next` key.
    fn forged_id(&self, edit: impl FnOnce(&mut Value)) -> String {
        let mut c = self.idc.clone();
        edit(&mut c);
        forge(&self.key, ID, &c)
    }

    fn active_kid(&self) -> String {
        let cfg = self.s.front.config();
        let k = cfg.keys.iter().find(|k| k.state == KeyState::Active);
        k.unwrap().kid.clone()
    }
}

fn unknown_client() -> String {
    format!("cl_{}", Ulid::from_bytes([9; 16]))
}

/// R07 core: a real ID token is never an access token, by header or by claim set.
#[tokio::test]
async fn confusion_id_token_as_access_refused() {
    let k = kit().await;
    k.refused(&k.id, "jws_typ_mismatch").await;
    let swapped = forge(&k.key, AT, &k.idc);
    k.refused(&swapped, "claims").await;
}

#[tokio::test]
async fn confusion_access_as_id_hint_refused() {
    let k = kit().await;
    k.hint_refused(&k.at, "jws_typ_mismatch").await;
    let swapped = forge(&k.key, ID, &k.access);
    k.hint_refused(&swapped, "claims").await;
}

#[tokio::test]
async fn confusion_alg_none_refused() {
    let k = kit().await;
    let header = format!(
        r#"{{"alg":"none","kid":"{}","typ":"at+jwt"}}"#,
        k.active_kid()
    );
    let token = forge_raw(&header, &k.access, &[]);
    k.refused(&token, "jws_unsupported_alg").await;
    k.hint_refused(
        &forge_raw(&header.replace("at+jwt", "JWT"), &k.idc, &[]),
        "jws_unsupported_alg",
    )
    .await;
}

/// HMAC-SHA256 over the token's signing input, keyed with `secret`.
fn hs256(header: &str, claims: &Value, secret: &[u8]) -> String {
    let b = |x: &[u8]| URL_SAFE_NO_PAD.encode(x);
    let input = format!("{}.{}", b(header.as_bytes()), b(&canonical_json(claims)));
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).unwrap();
    mac.update(input.as_bytes());
    let sig = mac.finalize().into_bytes();
    forge_raw(header, claims, &sig)
}

#[tokio::test]
async fn confusion_hs256_with_public_key_refused() {
    let k = kit().await;
    let cfg = k.s.front.config();
    let jwk = &cfg
        .keys
        .iter()
        .find(|x| x.kid == k.active_kid())
        .unwrap()
        .public_jwk;
    let canonical = canonical_json(&serde_json::to_value(jwk).unwrap());
    let mut sec1 = vec![0x04];
    for c in [&jwk.x, &jwk.y] {
        sec1.extend(URL_SAFE_NO_PAD.decode(c).unwrap());
    }
    let header = format!(r#"{{"alg":"HS256","kid":"{}","typ":"at+jwt"}}"#, jwk.kid);
    for secret in [canonical.as_slice(), sec1.as_slice()] {
        k.refused(&hs256(&header, &k.access, secret), "jws_unsupported_alg")
            .await;
    }
}

/// The header must be exactly `{alg, kid, typ}`: every extra member and a repeated `alg` is
/// refused before the signature is looked at (the label is `jws_malformed`, never
/// `jws_bad_signature`).
#[tokio::test]
async fn confusion_header_extras_refused() {
    let k = kit().await;
    let kid = k.key.public_jwk().kid;
    let jwk = serde_json::to_string(&k.key.public_jwk()).unwrap();
    let base = format!(r#""kid":"{kid}","typ":"at+jwt""#);
    let headers = [
        format!(r#"{{"alg":"ES256",{base},"jku":"https://evil.example.com/jwks"}}"#),
        format!(r#"{{"alg":"ES256",{base},"jwk":{jwk}}}"#),
        format!(r#"{{"alg":"ES256",{base},"x5u":"https://evil.example.com/x5u"}}"#),
        format!(r#"{{"alg":"ES256",{base},"crit":["exp"]}}"#),
        format!(r#"{{"alg":"HS256",{base},"alg":"ES256"}}"#),
    ];
    let real_sig = URL_SAFE_NO_PAD
        .decode(k.forged(|_| ()).rsplit('.').next().unwrap())
        .unwrap();
    for h in headers {
        k.refused(&forge_raw(&h, &k.access, &real_sig), "jws_malformed")
            .await;
    }
}

#[tokio::test]
async fn confusion_wrong_iss_refused() {
    let k = kit().await;
    k.refused(&k.forged(|c| c["iss"] = json!(OTHER_ISS)), "iss")
        .await;
    k.hint_refused(&k.forged_id(|c| c["iss"] = json!(OTHER_ISS)), "iss")
        .await;
}

#[tokio::test]
async fn confusion_wrong_aud_refused() {
    let k = kit().await;
    let (blog, _) = crate::oidc::harness::app_client(&k.s.front, "blog", crate::oidc::shop::CB);
    let cfg = k.s.front.config();
    let gate = cfg.clients.iter().find(|c| c.kind == ClientKind::Gate);
    let gate = gate
        .expect("the realm has a gate client")
        .client_id
        .to_string();
    for aud in [unknown_client(), gate] {
        let both = |c: &mut Value| {
            c["aud"] = json!(aud);
            c["client_id"] = json!(aud);
        };
        k.refused(&k.forged(both), "aud").await;
        let pair = |c: &mut Value| {
            c["aud"] = json!(aud);
            c["azp"] = json!(aud);
        };
        k.hint_refused(&k.forged_id(pair), "aud").await;
    }
    k.refused(&k.forged(|c| c["aud"] = json!(blog.to_string())), "aud")
        .await;
    k.hint_refused(&k.forged_id(|c| c["azp"] = json!(blog.to_string())), "aud")
        .await;
}

#[tokio::test]
async fn confusion_expired_refused() {
    let k = kit().await;
    let exp = k.access["exp"].as_i64().unwrap();
    k.s.front.clock.set(exp - 1);
    k.access(&k.at, Expiry::Enforce).await.unwrap();
    k.s.front.clock.set(exp);
    k.refused(&k.at, "expired").await;
    let got = k.access(&k.at, Expiry::Ignore).await.unwrap();
    assert_eq!(got.exp, exp);
}

#[tokio::test]
async fn confusion_not_yet_valid_refused() {
    let k = kit().await;
    let now = k.now();
    let early = k.forged(|c| {
        c["iat"] = json!(now + 1);
        c["exp"] = json!(now + 301);
    });
    k.refused(&early, "not_yet_valid").await;
    k.s.front.clock.set(now + 1);
    k.access(&early, Expiry::Enforce).await.unwrap();
}

#[tokio::test]
async fn confusion_unknown_kid_refused() {
    let k = kit().await;
    let stranger = SigningKey::from_scalar_bytes(&[3; 32]).unwrap();
    k.refused(&forge(&stranger, AT, &k.access), "jws_unknown_kid")
        .await;
    k.hint_refused(&forge(&stranger, ID, &k.idc), "jws_unknown_kid")
        .await;
}

/// R09, validation part: a retired key is out of the verification set even while the
/// configuration still holds it.
#[tokio::test]
async fn confusion_retired_key_refused() {
    let k = kit().await;
    let retired = install_key(&k.s.front, KeyState::Retired);
    k.refused(&forge(&retired, AT, &k.access), "jws_unknown_kid")
        .await;
    k.hint_refused(&forge(&retired, ID, &k.idc), "jws_unknown_kid")
        .await;
}

/// R09, overlap: tokens from the `next`, `active` and `retiring` keys all verify.
#[tokio::test]
async fn r09_next_and_retiring_keys_verify() {
    let k = kit().await;
    let retiring = install_key(&k.s.front, KeyState::Retiring);
    let tokens = [
        k.at.clone(),
        k.forged(|_| ()),
        forge(&retiring, AT, &k.access),
    ];
    for t in &tokens {
        let got = k.access(t, Expiry::Enforce).await.unwrap();
        assert_eq!(got.jti.to_string(), k.access["jti"]);
        assert_eq!(got.gid.to_string(), k.access["gid"]);
        assert_eq!(got.client_id, got.aud);
        assert_eq!(got.scope, "openid profile");
        assert_eq!(cross_check(&k.s.front, t, AT).unwrap(), k.access);
    }
    for t in [k.id.clone(), forge(&retiring, ID, &k.idc)] {
        k.hint(&t).await.unwrap();
        cross_check(&k.s.front, &t, ID).unwrap();
    }
}

type Edit = Box<dyn Fn(&mut Value)>;

#[tokio::test]
async fn confusion_claim_shape_refused() {
    let k = kit().await;
    let edits: [(&str, Edit); 5] = [
        ("jti", Box::new(|c| c["jti"] = json!("not-a-ulid"))),
        ("exp", Box::new(|c| c["exp"] = json!(c["exp"].to_string()))),
        (
            "gid",
            Box::new(|c| drop(c.as_object_mut().unwrap().remove("gid"))),
        ),
        ("extra", Box::new(|c| c["admin"] = json!(true))),
        ("null sid", Box::new(|c| c["sid"] = Value::Null)),
    ];
    for (what, edit) in edits {
        let token = k.forged(|c| edit(c));
        assert_eq!(
            k.access(&token, Expiry::Enforce).await.unwrap_err(),
            Invalid("claims"),
            "{what}"
        );
        assert!(cross_check(&k.s.front, &token, AT).is_err(), "{what}");
    }
    let hint = k.forged_id(|c| c["admin"] = json!(true));
    k.hint_refused(&hint, "claims").await;
}

/// R19: realm `b` shares the installed keys with `a` (one configuration, another issuer),
/// so only the `iss` check tells their tokens apart.
#[tokio::test]
async fn confusion_other_realm_token_refused() {
    let k = kit().await;
    let a = k.realm().await;
    let mut cfg = (*a.config).clone();
    cfg.realm.issuer = OTHER_ISS.to_owned();
    let b = RealmCtx {
        config: Arc::new(cfg),
        ..a.clone()
    };
    let now = k.now();
    let for_b = k.forged(|c| c["iss"] = json!(OTHER_ISS));
    verify_access(&b, &for_b, now, Expiry::Enforce).unwrap();
    for (realm, token) in [(&b, &k.at), (&a, &for_b)] {
        let got = verify_access(realm, token, now, Expiry::Enforce);
        assert_eq!(got.unwrap_err(), Invalid("iss"));
    }
    assert_eq!(verify_id_hint(&b, &k.id).unwrap_err(), Invalid("iss"));
}

/// Contract §4.8: a hint may be expired.
#[tokio::test]
async fn hint_expired_still_verifies() {
    let k = kit().await;
    k.s.front.clock.advance(86_400);
    let got = k.hint(&k.id).await.unwrap();
    assert_eq!(got.sub.to_string(), k.idc["sub"]);
    assert_eq!(got.aud.to_string(), k.idc["aud"]);
    assert_eq!(got.sid.to_string(), k.idc["sid"]);
    assert_eq!(k.s.client, got.aud);
}

/// Contract §4.8: a hint signed by a key that has since become `retiring` still verifies.
#[tokio::test]
async fn hint_from_retiring_key_verifies() {
    let k = kit().await;
    let mut cfg = (*k.s.front.config()).clone();
    for key in &mut cfg.keys {
        key.state = match key.state {
            KeyState::Active => KeyState::Retiring,
            KeyState::Next => KeyState::Active,
            s => s,
        };
    }
    write_config(&k.s.front.env.paths.config_dir(), &cfg).unwrap();
    assert!(k
        .s
        .front
        .config()
        .keys
        .iter()
        .all(|x| x.state != KeyState::Next));
    let got = k.hint(&k.id).await.unwrap();
    assert_eq!(got.sid.to_string(), k.idc["sid"]);
    k.access(&k.at, Expiry::Enforce).await.unwrap();
}

/// Pinned refusals: duplicate payload keys, an `aud` array, a missing `kid`, RS256 and a
/// wrong-case `typ` are each refused by an explicit rule.
#[tokio::test]
async fn confusion_malformed_forms_refused() {
    let k = kit().await;
    // A duplicate payload key: signed validly, refused as claims.
    let text = String::from_utf8(canonical_json(&k.access)).unwrap();
    let dup = text.replacen('{', r#"{"iss":"x","#, 1);
    let token = nbm_jws::sign_compact(&k.key, AT, dup.as_bytes());
    assert_eq!(
        k.access(&token, Expiry::Enforce).await.unwrap_err(),
        Invalid("claims")
    );
    // An `aud` array, even one holding the right client.
    let aud = k.access["aud"].clone();
    k.refused(&k.forged(|c| c["aud"] = json!([aud])), "claims")
        .await;
    // No `kid`, and RS256.
    let sig = URL_SAFE_NO_PAD
        .decode(k.forged(|_| ()).rsplit('.').next().unwrap())
        .unwrap();
    let no_kid = forge_raw(r#"{"alg":"ES256","typ":"at+jwt"}"#, &k.access, &sig);
    k.refused(&no_kid, "jws_malformed").await;
    let kid = k.key.public_jwk().kid;
    let rs = format!(r#"{{"alg":"RS256","kid":"{kid}","typ":"at+jwt"}}"#);
    k.refused(&forge_raw(&rs, &k.access, &sig), "jws_unsupported_alg")
        .await;
    // `typ` is compared exactly.
    for typ in ["AT+JWT", "jwt"] {
        let t = forge(&k.key, typ, &k.access);
        k.refused(&t, "jws_typ_mismatch").await;
    }
    let t = forge(&k.key, "jwt", &k.idc);
    k.hint_refused(&t, "jws_typ_mismatch").await;
}

/// The length cap runs before any parsing, at both entry points.
#[tokio::test]
async fn token_length_is_capped() {
    let k = kit().await;
    let long = "a".repeat(MAX_TOKEN + 1);
    assert_eq!(
        k.access(&long, Expiry::Ignore).await.unwrap_err(),
        Invalid("too_long")
    );
    assert_eq!(k.hint(&long).await.unwrap_err(), Invalid("too_long"));
    let edge = "a".repeat(MAX_TOKEN);
    let got = k.access(&edge, Expiry::Ignore).await.unwrap_err();
    assert_ne!(got, Invalid("too_long"));
}

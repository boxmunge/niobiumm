//! The test authenticator, checked against the relying-party library it stands in for.
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use serde_json::{json, Value};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Uuid, WebauthnError,
};
use webauthn_rs::{Webauthn, WebauthnBuilder};

const RP: &str = "auth.example.com";
const ORIGIN: &str = "https://auth.example.com";

fn rp() -> Webauthn {
    let origin = Url::parse(ORIGIN).expect("origin");
    WebauthnBuilder::new(RP, &origin)
        .expect("builder")
        .rp_name("Example")
        .build()
        .expect("webauthn")
}

fn start_reg(w: &Webauthn, user: Uuid) -> (Value, PasskeyRegistration) {
    let (ccr, state) = w
        .start_passkey_registration(user, "ann", "Ann", None)
        .expect("start registration");
    (serde_json::to_value(&ccr).expect("ccr json"), state)
}

fn register(
    w: &Webauthn,
    auth: &mut TestAuthenticator,
    k: &Knobs,
) -> (Uuid, Result<Passkey, WebauthnError>) {
    let user = Uuid::new_v4();
    let (ccr, state) = start_reg(w, user);
    let cred: RegisterPublicKeyCredential =
        serde_json::from_value(auth.register(&ccr, ORIGIN, k)).expect("credential json");
    (user, w.finish_passkey_registration(&cred, &state))
}

fn start_auth(w: &Webauthn) -> (Value, DiscoverableAuthentication) {
    let (rcr, state) = w.start_discoverable_authentication().expect("start auth");
    (serde_json::to_value(&rcr).expect("rcr json"), state)
}

fn sign_in(
    w: &Webauthn,
    auth: &mut TestAuthenticator,
    pk: &Passkey,
    user: Uuid,
    k: &Knobs,
) -> Result<u32, WebauthnError> {
    let (rcr, state) = start_auth(w);
    let cred: PublicKeyCredential =
        serde_json::from_value(auth.authenticate(&rcr, ORIGIN, k)).expect("assertion json");
    let (uid, _) = w.identify_discoverable_authentication(&cred)?;
    assert_eq!(uid, user);
    w.finish_discoverable_authentication_v2(&cred, state, pk)
        .map(|r| r.counter())
}

#[test]
fn registers_and_signs_in_discoverably() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let pk = pk.expect("registration accepted");
    let ids = auth.credential_ids(RP);
    assert_eq!(ids.len(), 1);
    assert_eq!(sign_in(&w, &mut auth, &pk, user, &Knobs::default()), Ok(1));
}

#[test]
fn uv_false_refused_by_rp() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let no_uv = Knobs {
        uv: false,
        ..Knobs::default()
    };
    let (_, r) = register(&w, &mut auth, &no_uv);
    assert_eq!(r.err(), Some(WebauthnError::UserNotVerified));

    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let pk = pk.expect("registration accepted");
    assert_eq!(
        sign_in(&w, &mut auth, &pk, user, &no_uv),
        Err(WebauthnError::UserNotVerified)
    );
}

#[test]
fn counter_regression_detected() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let mut pk = pk.expect("registration accepted");
    let (rcr, state) = start_auth(&w);
    let cred: PublicKeyCredential =
        serde_json::from_value(auth.authenticate(&rcr, ORIGIN, &Knobs::default())).expect("json");
    let res = w
        .finish_discoverable_authentication_v2(&cred, state, &pk)
        .expect("first sign-in");
    assert_eq!(res.counter(), 1);
    pk.update_credential(&res);
    let id = auth.credential_ids(RP).remove(0);
    auth.set_counter(&id, 0);
    assert_eq!(
        sign_in(&w, &mut auth, &pk, user, &Knobs::default()),
        Err(WebauthnError::CredentialPossibleCompromise)
    );
}

#[test]
fn wrong_origin_refused() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let pk = pk.expect("registration accepted");
    let k = Knobs {
        origin: Some("https://evil.example.net".into()),
        ..Knobs::default()
    };
    assert_eq!(
        sign_in(&w, &mut auth, &pk, user, &k),
        Err(WebauthnError::InvalidRPOrigin)
    );
}

#[test]
fn wrong_rp_id_refused() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let pk = pk.expect("registration accepted");
    let k = Knobs {
        rp_id: Some("other.example.com".into()),
        ..Knobs::default()
    };
    assert_eq!(
        sign_in(&w, &mut auth, &pk, user, &k),
        Err(WebauthnError::InvalidRPIDHash)
    );
}

#[test]
fn passkey_json_exposes_backup_flags() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let k = Knobs {
        be: true,
        bs: true,
        ..Knobs::default()
    };
    let (_, pk) = register(&w, &mut auth, &k);
    let v = serde_json::to_value(pk.expect("registration accepted")).expect("passkey json");
    assert_eq!(v["cred"]["backup_eligible"], json!(true));
    assert_eq!(v["cred"]["backup_state"], json!(true));
}

#[test]
fn cred_props_rk_is_reported_when_set() {
    let w = rp();
    let (ccr, _) = start_reg(&w, Uuid::new_v4());
    let mut auth = TestAuthenticator::new();
    let k = Knobs {
        cred_props_rk: Some(false),
        ..Knobs::default()
    };
    let v = auth.register(&ccr, ORIGIN, &k);
    assert_eq!(
        v["clientExtensionResults"],
        json!({"credProps": {"rk": false}})
    );
    let v = auth.register(&ccr, ORIGIN, &Knobs::default());
    assert_eq!(v["clientExtensionResults"], json!({}));
}

fn b64(v: &Value) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(v.as_str().expect("string"))
        .expect("base64url")
}

fn request(allow: &[&str]) -> Value {
    let (mut rcr, _) = start_auth(&rp());
    rcr["publicKey"]["allowCredentials"] = Value::Array(
        allow
            .iter()
            .map(|id| json!({"id": id, "type": "public-key"}))
            .collect(),
    );
    rcr
}

fn used_id(auth: &mut TestAuthenticator, rcr: &Value, k: &Knobs) -> String {
    auth.authenticate(rcr, ORIGIN, k)["id"]
        .as_str()
        .expect("id")
        .to_owned()
}

/// Authenticator-data flags byte of a register or authenticate result.
fn flags_byte(v: &Value) -> u8 {
    let r = &v["response"];
    let auth = match r.get("authenticatorData") {
        Some(a) => b64(a),
        None => {
            let ao = b64(&r["attestationObject"]);
            let at = ao
                .windows(8)
                .position(|w| w == b"authData")
                .expect("authData");
            ao.get(at + 8 + 2..).expect("auth data").to_vec()
        }
    };
    *auth.get(32).expect("flags byte")
}

#[test]
fn credential_selection_and_reregistration() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (ua, _) = register(&w, &mut auth, &Knobs::default());
    let (ub, _) = register(&w, &mut auth, &Knobs::default());
    let ids = auth.credential_ids(RP);
    let (a, b) = (ids[0].clone(), ids[1].clone());
    let d = Knobs::default();
    assert_eq!(used_id(&mut auth, &request(&[&b, &a]), &d), b);
    let pick_a = Knobs {
        pick: Some(a.clone()),
        ..Knobs::default()
    };
    assert_eq!(used_id(&mut auth, &request(&[]), &pick_a), a);
    assert_eq!(used_id(&mut auth, &request(&[]), &d), b);

    let (ccr, _) = start_reg(&w, ua);
    auth.register(&ccr, ORIGIN, &d);
    assert_eq!(auth.credential_ids(RP).len(), 2);
    let (ccr, _) = start_reg(&w, ub);
    auth.register(&ccr, ORIGIN, &d);
    assert_eq!(auth.credential_ids(RP).len(), 2);
}

#[test]
#[should_panic(expected = "pick names an unknown credential")]
fn unknown_pick_panics() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    register(&w, &mut auth, &Knobs::default())
        .1
        .expect("registered");
    let k = Knobs {
        pick: Some("nope".into()),
        ..Knobs::default()
    };
    auth.authenticate(&request(&[]), ORIGIN, &k);
}

#[test]
fn up_false_refused_on_sign_in() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let pk = pk.expect("registered");
    let k = Knobs {
        up: false,
        ..Knobs::default()
    };
    let err = sign_in(&w, &mut auth, &pk, user, &k).expect_err("refused");
    assert_eq!(err, WebauthnError::UserNotPresent);
}

#[test]
fn backup_flags_set_on_both_ceremonies() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (ccr, _) = start_reg(&w, Uuid::new_v4());
    let k = Knobs {
        be: true,
        bs: true,
        ..Knobs::default()
    };
    assert_eq!(
        flags_byte(&auth.register(&ccr, ORIGIN, &k)),
        0x01 | 0x04 | 0x08 | 0x10 | 0x40
    );
    assert_eq!(
        flags_byte(&auth.authenticate(&request(&[]), ORIGIN, &k)),
        0x01 | 0x04 | 0x08 | 0x10
    );
    let plain = Knobs::default();
    assert_eq!(
        flags_byte(&auth.authenticate(&request(&[]), ORIGIN, &plain)),
        0x05
    );
}

#[test]
fn origin_and_rp_id_knobs_refused_on_register() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let bad_origin = Knobs {
        origin: Some("https://evil.example.net".into()),
        ..Knobs::default()
    };
    assert_eq!(
        register(&w, &mut auth, &bad_origin).1.err(),
        Some(WebauthnError::InvalidRPOrigin)
    );
    let bad_rp = Knobs {
        rp_id: Some("other.example.com".into()),
        ..Knobs::default()
    };
    assert_eq!(
        register(&w, &mut auth, &bad_rp).1.err(),
        Some(WebauthnError::InvalidRPIDHash)
    );
}

#[test]
fn fixed_counter_is_signed_without_incrementing() {
    let w = rp();
    let mut auth = TestAuthenticator::new();
    let (user, pk) = register(&w, &mut auth, &Knobs::default());
    let pk = pk.expect("registration accepted");
    let synced = Knobs {
        fixed_counter: Some(0),
        ..Knobs::default()
    };
    assert_eq!(sign_in(&w, &mut auth, &pk, user, &synced), Ok(0));
    assert_eq!(sign_in(&w, &mut auth, &pk, user, &synced), Ok(0));
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::cache::fixtures::{sample_config, REALM_A};
use webauthn_rs_proto::{
    AttestationConveyancePreference, ResidentKeyRequirement, UserVerificationPolicy,
};

fn settings() -> nbm_store::RealmSettings {
    sample_config(REALM_A, "shop", "auth.example.com", &[]).realm
}

#[test]
fn webauthn_for_uses_exact_auth_host() {
    let rp = webauthn_for(&settings()).unwrap();
    let id = webauthn_rs::prelude::Uuid::from_u128(7);
    let (mut ccr, _state) = rp
        .start_passkey_registration(id, "ann", "Ann", None)
        .unwrap();
    assert_eq!(ccr.public_key.rp.id, "auth.example.com");
    assert_eq!(ccr.public_key.rp.name, "Shop");
    assert_eq!(
        ccr.public_key
            .authenticator_selection
            .as_ref()
            .unwrap()
            .user_verification,
        UserVerificationPolicy::Required
    );
    assert!(matches!(
        ccr.public_key.attestation,
        Some(AttestationConveyancePreference::None)
    ));
    assert_eq!(ccr.public_key.timeout, Some(300_000));
    require_resident_key(&mut ccr).unwrap();
    let sel = ccr.public_key.authenticator_selection.as_ref().unwrap();
    assert_eq!(sel.resident_key, Some(ResidentKeyRequirement::Required));
    assert!(sel.require_resident_key);
    let (rcr, _auth) = rp.start_discoverable_authentication().unwrap();
    assert_eq!(rcr.public_key.timeout, Some(300_000));
    assert_eq!(rcr.public_key.rp_id, "auth.example.com");
}

/// A log line names the library's check, never the text its payload carries.
#[test]
fn variant_name_drops_the_payload() {
    let parsed = serde_json::from_str::<u8>("\"secret from the browser\"").unwrap_err();
    let e = WebauthnError::ParseJSONFailure(parsed);
    assert_eq!(variant_name(&e), "ParseJSONFailure");
    assert_eq!(
        variant_name(&WebauthnError::UserNotVerified),
        "UserNotVerified"
    );
    assert_eq!(failure_name(&WebauthnError::InvalidUsername), "Rejected");
}

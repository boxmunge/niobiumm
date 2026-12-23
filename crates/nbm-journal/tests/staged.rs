#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;

use common::*;
use nbm_journal::{Event, Refusal, StagedEvent, MAX_STAGED_BYTES};
use serde_json::{json, Value};

fn parse(v: &Value) -> Result<StagedEvent, Refusal> {
    StagedEvent::parse(&serde_json::to_vec(v).unwrap())
}

fn staged(event: &str, subject: Value) -> Value {
    json!({
        "event": event,
        "subject": subject,
        "claimed_at": 1_766_140_799,
        "claimed_actor": {"kind": "user", "id": UID}
    })
}

#[test]
fn staged_accepts_every_front_event_with_its_exact_subject() {
    let cred = "AAECAwQFBgcICQ";
    let ulid = "01jf00000000000000000000zz";
    let cases = [
        ("user.created", json!({"user_id": UID})),
        ("user.disabled", json!({"user_id": UID})),
        ("user.enabled", json!({"user_id": UID})),
        ("user.reinvited", json!({"user_id": UID})),
        (
            "credential.added",
            json!({"user_id": UID, "credential_id": cred}),
        ),
        (
            "credential.removed",
            json!({"user_id": UID, "credential_id": cred}),
        ),
        ("role.assigned", json!({"user_id": UID, "role": "member"})),
        ("role.unassigned", json!({"user_id": UID, "role": "member"})),
        ("realm_admin.granted", json!({"user_id": UID})),
        ("realm_admin.revoked", json!({"user_id": UID})),
        ("session.ended", json!({"user_id": UID, "sid": ulid})),
        ("signout.everywhere", json!({"user_id": UID})),
        (
            "family.revoked",
            json!({"gid": ulid, "reason": "reuse_detected"}),
        ),
        ("jti.denied", json!({"jti": ulid})),
        ("invite.voided", json!({"invite_id": format!("inv_{ulid}")})),
    ];
    for (event, subject) in cases {
        let e = parse(&staged(event, subject.clone())).unwrap_or_else(|r| panic!("{event}: {r:?}"));
        assert_eq!(e.event.as_str(), event);
        assert!(e.event.front_may_stage());
        assert_eq!(e.subject, subject);
        assert_eq!(e.claimed_at, 1_766_140_799);
    }
}

#[test]
fn staged_unknown_event_refused() {
    let r = parse(&staged("user.exploded", json!({"user_id": UID})));
    assert_eq!(r.unwrap_err(), Refusal::UnknownEvent);
    assert_eq!(Refusal::UnknownEvent.reason(), "unknown_event");
}

#[test]
fn staged_admin_only_event_refused() {
    for (event, subject) in [
        ("realm.applied", json!({"revision": 9, "config": {}})),
        ("journal.rejected", json!({"after_seq": 1, "rejected": [2]})),
        (
            "snapshot.taken",
            json!({"generation_sha256": "0".repeat(64), "head": {"seq": 1, "hash": "0".repeat(64)}}),
        ),
        (
            "realm.created",
            json!({"slug": "shop", "auth_host": "auth.example.com"}),
        ),
        (
            "journal.refused",
            json!({"count": 1, "reasons": {"bad_json": 1}}),
        ),
    ] {
        assert_eq!(
            parse(&staged(event, subject)).unwrap_err(),
            Refusal::AdminOnlyEvent,
            "{event}"
        );
    }
    assert!(!Event::RealmApplied.front_may_stage());
    assert_eq!(Refusal::AdminOnlyEvent.reason(), "admin_only_event");
}

#[test]
fn staged_oversize_refused() {
    let mut bytes = serde_json::to_vec(&role_assigned()).unwrap();
    bytes.resize(MAX_STAGED_BYTES, b' ');
    assert!(
        StagedEvent::parse(&bytes).is_ok(),
        "exactly 4 KiB is allowed"
    );
    bytes.push(b' ');
    assert_eq!(StagedEvent::parse(&bytes).unwrap_err(), Refusal::TooLarge);
    assert_eq!(Refusal::TooLarge.reason(), "too_large");
}

#[test]
fn staged_extra_subject_field_refused() {
    let r = parse(&staged(
        "role.assigned",
        json!({"user_id": UID, "role": "member", "seq": 1}),
    ));
    assert_eq!(r.unwrap_err(), Refusal::BadSubject);
    assert_eq!(Refusal::BadSubject.reason(), "bad_subject");
}

#[test]
fn staged_missing_or_malformed_subject_field_refused() {
    for subject in [
        json!({"user_id": UID}),
        json!({"user_id": UID.to_uppercase(), "role": "member"}),
        json!({"user_id": UID, "role": "Member"}),
        json!({"user_id": UID, "role": 1}),
        json!([UID, "member"]),
    ] {
        assert_eq!(
            parse(&staged("role.assigned", subject.clone())).unwrap_err(),
            Refusal::BadSubject,
            "{subject}"
        );
    }
    let bad_cred = staged(
        "credential.added",
        json!({"user_id": UID, "credential_id": "not base64url!"}),
    );
    assert_eq!(parse(&bad_cred).unwrap_err(), Refusal::BadSubject);
    let bad_invite = staged("invite.voided", json!({"invite_id": UID}));
    assert_eq!(parse(&bad_invite).unwrap_err(), Refusal::BadSubject);
}

#[test]
fn staged_credential_id_must_decode_canonically() {
    // "AB" and "AAB" pass the alphabet and length rule but carry non-zero trailing bits.
    for event in ["credential.added", "credential.removed"] {
        for id in ["AB", "AAB", "AAAAAB"] {
            let row = staged(event, json!({"user_id": UID, "credential_id": id}));
            assert_eq!(
                parse(&row).unwrap_err(),
                Refusal::BadSubject,
                "{event} {id}"
            );
        }
        for id in ["AA", "AAA", "AQL_"] {
            let row = staged(event, json!({"user_id": UID, "credential_id": id}));
            assert!(parse(&row).is_ok(), "{event} {id}");
        }
    }
    // 1023 bytes (1364 characters) is the longest credential id; 1024 (1366) is refused.
    let long = |bytes: usize| "A".repeat(if bytes == 1023 { 1364 } else { 1366 });
    let ok = staged(
        "credential.added",
        json!({"user_id": UID, "credential_id": long(1023)}),
    );
    assert!(parse(&ok).is_ok());
    let over = staged(
        "credential.added",
        json!({"user_id": UID, "credential_id": long(1024)}),
    );
    assert_eq!(parse(&over).unwrap_err(), Refusal::BadSubject);
}

#[test]
fn staged_envelope_must_be_exact() {
    // A forged seq, time or origin at the top level is not "claimed": it is refused.
    let mut forged = role_assigned();
    forged["seq"] = json!(1);
    assert_eq!(parse(&forged).unwrap_err(), Refusal::BadShape);
    let mut missing = role_assigned();
    missing.as_object_mut().unwrap().remove("claimed_at");
    assert_eq!(parse(&missing).unwrap_err(), Refusal::BadShape);
    let mut bad_actor = role_assigned();
    bad_actor["claimed_actor"] = json!({"kind": "admin_socket", "id": "x"});
    assert_eq!(parse(&bad_actor).unwrap_err(), Refusal::BadClaim);
    assert_eq!(StagedEvent::parse(b"{nope").unwrap_err(), Refusal::BadJson);
    assert_eq!(
        StagedEvent::parse(&[0xff, 0xfe]).unwrap_err(),
        Refusal::BadJson
    );
    assert_eq!(StagedEvent::parse(b"[]").unwrap_err(), Refusal::BadShape);
}

#[test]
fn staged_claims_go_to_details() {
    let e = parse(&role_assigned()).unwrap();
    assert_eq!(
        e.details(),
        json!({"claimed": {"at": 1_766_140_799, "actor": {"kind": "user", "id": UID}}})
    );
}

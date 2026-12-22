#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use nbm_store::invite_token::{new_invite_id, EnrolmentToken, InviteToken};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

#[test]
fn token_shape_and_hash() {
    let (t, h) = InviteToken::generate().unwrap();
    let url = t.url("https://auth.example.com/r/shop");
    let text = url
        .strip_prefix("https://auth.example.com/r/shop/invite#")
        .unwrap();
    let body = text.strip_prefix("nbmiv_").unwrap();
    assert_eq!(body.len(), 43);
    assert!(body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert_eq!(h, <[u8; 32]>::from(Sha256::digest(text.as_bytes())));
    assert!(!format!("{t:?}").contains("nbmiv_"));
    assert_eq!(format!("{t:?}"), "InviteToken(<redacted>)");
}

#[test]
fn invite_ids_distinct() {
    let mut seen = HashSet::new();
    for _ in 0..1000 {
        let id = new_invite_id().unwrap().to_string();
        let ulid = id.strip_prefix("inv_").unwrap();
        assert_eq!(ulid.len(), 26);
        assert!(ulid
            .bytes()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()));
        assert!(seen.insert(id));
    }
}

#[test]
fn enrolment_token_shape_and_hash() {
    let (t, h) = EnrolmentToken::generate().unwrap();
    let body = t.as_str().strip_prefix("nbmen_").unwrap();
    assert_eq!(body.len(), 43);
    assert!(body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert_eq!(h, <[u8; 32]>::from(Sha256::digest(t.as_str().as_bytes())));
    assert_eq!(format!("{t:?}"), "EnrolmentToken(<redacted>)");
}

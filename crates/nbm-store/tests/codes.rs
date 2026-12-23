#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::codes::*;
use nbm_types::{ClientId, RedirectUri, UserId};

const USER: &str = "01jf1000000000000000000001";
const NOW: i64 = 1_000;

fn new(hash: u8) -> NewCode {
    NewCode {
        hash: [hash; 32],
        client_id: ClientId::parse("cl_01jf0000000000000000000002").unwrap(),
        redirect_uri: RedirectUri::parse("https://app.example.com/cb").unwrap(),
        challenge: "chal".into(),
        nonce: Some("n-1".into()),
        scope: "openid profile".into(),
        session_hash: [9; 32],
        user_id: UserId::parse(USER).unwrap(),
        auth_time: 990,
        amr: r#"["hwk","user"]"#.into(),
        now: NOW,
        enrolment: None,
    }
}

fn count(s: &nbm_store::Store) -> i64 {
    s.read_tx(|tx| {
        Ok(tx
            .query_row("SELECT COUNT(*) FROM codes", [], |r| r.get(0))
            .unwrap())
    })
    .unwrap()
}

fn stored() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| insert(tx, &new(1))).unwrap();
    (d, s)
}

#[test]
fn code_take_is_single_use() {
    let (_d, mut s) = stored();
    let row = s
        .write_tx(|tx| take(tx, &[1; 32], NOW + 1, None))
        .unwrap()
        .unwrap();
    assert_eq!(row.redirect_uri, "https://app.example.com/cb");
    assert_eq!(row.nonce.as_deref(), Some("n-1"));
    assert_eq!(row.session_hash, [9; 32]);
    assert_eq!(row.auth_time, 990);
    assert!(s
        .write_tx(|tx| take(tx, &[1; 32], NOW + 1, None))
        .unwrap()
        .is_none());
}

#[test]
fn expired_code_is_deleted_and_none() {
    let (_d, mut s) = stored();
    let at = NOW + CODE_TTL;
    assert!(s
        .write_tx(|tx| take(tx, &[1; 32], at, None))
        .unwrap()
        .is_none());
    assert_eq!(count(&s), 0);
}

#[test]
fn code_just_before_expiry_is_live() {
    let (_d, mut s) = stored();
    assert!(s
        .write_tx(|tx| take(tx, &[1; 32], NOW + CODE_TTL - 1, None))
        .unwrap()
        .is_some());
}

#[test]
fn code_before_restore_epoch_refused() {
    let (_d, mut s) = stored();
    let got = s
        .write_tx(|tx| take(tx, &[1; 32], NOW + 1, Some(NOW + 1)))
        .unwrap();
    assert!(got.is_none());
    assert_eq!(count(&s), 0);
}

#[test]
fn unknown_code_is_none() {
    let (_d, mut s) = stored();
    assert!(s
        .write_tx(|tx| take(tx, &[2; 32], NOW, None))
        .unwrap()
        .is_none());
    assert_eq!(count(&s), 1);
}

#[test]
fn code_carries_enrolment_outcome() {
    use nbm_store::enrolments::Outcome;
    let (_d, p) = fresh();
    let mut s = admin(&p);
    for (n, o) in [
        (1u8, None),
        (2, Some(Outcome::New)),
        (3, Some(Outcome::Existing)),
    ] {
        let c = NewCode {
            enrolment: o,
            ..new(n)
        };
        s.write_tx(|tx| insert(tx, &c)).unwrap();
        let row = s
            .write_tx(|tx| take(tx, &[n; 32], NOW + 1, None))
            .unwrap()
            .unwrap();
        assert_eq!(row.enrolment, o);
    }
}

#[test]
fn a_session_holds_a_bounded_number_of_codes() {
    let (_d, mut s) = stored();
    for h in 2..=40u8 {
        let mut c = new(h);
        c.now = NOW + i64::from(h);
        s.write_tx(|tx| insert(tx, &c)).unwrap();
    }
    assert_eq!(count(&s), PER_SESSION);
    // The oldest went first; the newest is still redeemable.
    assert!(s
        .write_tx(|tx| take(tx, &[1; 32], NOW + 1, None))
        .unwrap()
        .is_none());
    assert!(s
        .write_tx(|tx| take(tx, &[40; 32], NOW + 41, None))
        .unwrap()
        .is_some());
    // Another session's codes are untouched.
    let mut other = new(41);
    other.session_hash = [8; 32];
    s.write_tx(|tx| insert(tx, &other)).unwrap();
    assert_eq!(count(&s), PER_SESSION);
}

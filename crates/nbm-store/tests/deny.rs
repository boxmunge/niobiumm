#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::deny::{insert, is_denied};
use nbm_types::Ulid;

#[test]
fn deny_insert_once_and_expires() {
    let (_d, p) = fresh();
    let mut s = admin(&p);
    let jti = Ulid::parse("01jf3000000000000000000001").unwrap();
    let other = Ulid::parse("01jf3000000000000000000002").unwrap();
    let exp = 10_000;
    assert!(s.write_tx(|tx| insert(tx, &jti, exp)).unwrap());
    assert!(!s.write_tx(|tx| insert(tx, &jti, exp + 50)).unwrap());
    assert!(s.read_tx(|tx| is_denied(tx, &jti, exp - 1)).unwrap());
    assert!(!s.read_tx(|tx| is_denied(tx, &jti, exp)).unwrap());
    assert!(!s.read_tx(|tx| is_denied(tx, &other, exp - 1)).unwrap());
}

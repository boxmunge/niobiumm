//! The gate cookies' names and attributes (contract §7).
#![allow(clippy::unwrap_used)]
use super::*;
use crate::cookies::TxnPurpose;
use nbm_types::RealmSlug;

#[test]
fn txn_name_is_the_purposes() {
    let slug = RealmSlug::parse("shop").unwrap();
    assert_eq!(TxnPurpose::GateTxn.cookie_name(&slug), TXN);
}

#[test]
fn attributes_are_exact() {
    let v = "A".repeat(43);
    let attrs = "Secure; HttpOnly; SameSite=Lax; Path=/";
    assert_eq!(
        set(&v, 77).unwrap(),
        format!("__Host-bm-gate={v}; {attrs}; Max-Age=77").as_str()
    );
    assert_eq!(
        clear(),
        format!("__Host-bm-gate=; {attrs}; Max-Age=0").as_str()
    );
    assert_eq!(
        set_txn("a.b").unwrap(),
        format!("__Host-bm-gate-txn=a.b; {attrs}; Max-Age=600").as_str()
    );
    assert_eq!(
        clear_txn(),
        format!("__Host-bm-gate-txn=; {attrs}; Max-Age=0").as_str()
    );
}

#[test]
fn read_needs_one_well_formed_value() {
    let v = "A".repeat(43);
    let h = |c: &str| {
        let mut m = HeaderMap::new();
        m.insert("cookie", c.parse().unwrap());
        m
    };
    assert_eq!(read(&h(&format!("__Host-bm-gate={v}"))), Some(v.as_str()));
    assert_eq!(read(&h(&format!("__Host-bm-gate-txn={v}"))), None);
    assert_eq!(
        read(&h(&format!("__Host-bm-gate={v}; __Host-bm-gate={v}"))),
        None
    );
    assert_eq!(read(&h("__Host-bm-gate=short")), None);
    assert_eq!(read(&HeaderMap::new()), None);
}

#[test]
fn bad_values_are_errors_not_panics() {
    let v = "A".repeat(43);
    for (value, age) in [
        ("short", 77),
        (&*"A".repeat(44), 77),
        (&*format!("{}\n", "A".repeat(42)), 77),
        (v.as_str(), 0),
        (v.as_str(), -1),
    ] {
        assert!(set(value, age).is_err(), "{value:?} {age}");
    }
    for value in ["", "a b", "a;b", "a\r\nSet-Cookie: x=y", "caf\u{e9}"] {
        assert!(set_txn(value).is_err(), "{value:?}");
    }
}

/// The §7.1 vectors, from the contract's published file.
fn vectors() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contract/v2/vectors/cookie-strip.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn request(id: u64) -> Vec<String> {
    let v = vectors();
    let vec = v["request"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == id)
        .unwrap();
    vec["cookie_lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_owned())
        .collect()
}

fn headers_of(lines: &[String]) -> HeaderMap {
    let mut m = HeaderMap::new();
    for l in lines {
        m.append("cookie", l.parse().unwrap());
    }
    m
}

#[test]
fn front_reads_only_exact_gate_cookie_names() {
    for id in [4, 6, 7] {
        assert_eq!(read(&headers_of(&request(id))), None, "vector {id}");
    }
    // Vector 8's shape: two `Cookie` lines (HTTP/2), the gate cookie on the second. Its own
    // value `x` is not well formed, so the same shape is read with a 43-character one.
    let v = "A".repeat(43);
    let lines = vec!["a=1".to_owned(), format!("__Host-bm-gate={v}; b=2")];
    assert_eq!(read(&headers_of(&lines)), Some(v.as_str()));
    assert_eq!(read(&headers_of(&request(8))), None, "x is too short");
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use nbm_store::audit::{append, row_hash, AuditEntry};
use serde_json::json;

fn entry(event: &str) -> AuditEntry {
    AuditEntry {
        at: 1_766_140_800,
        actor_kind: "admin_socket".into(),
        actor_id: Some("operator:test".into()),
        event: event.into(),
        target: None,
        source_ip: None,
        request_id: Some("t1".into()),
        details: json!({"b": 2, "a": 1}),
    }
}

#[test]
fn appends_are_numbered_and_hash_chained() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    let (one, two) = (entry("realm.applied"), entry("brand.asset_stored"));
    assert_eq!(s.write_tx(|tx| append(tx, &one)).unwrap(), 1);
    assert_eq!(s.write_tx(|tx| append(tx, &two)).unwrap(), 2);
    let c = rusqlite::Connection::open(&path).unwrap();
    let rows: Vec<(i64, String, Vec<u8>, Vec<u8>)> = c
        .prepare("SELECT seq, details, prev_hash, hash FROM audit ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, r#"{"a":1,"b":2}"#);
    assert_eq!(rows[0].2, vec![0u8; 32]);
    assert_eq!(rows[0].3, row_hash(1, &[0; 32], &one).to_vec());
    assert_eq!(rows[1].2, rows[0].3);
    let prev: [u8; 32] = rows[0].3.clone().try_into().unwrap();
    assert_eq!(rows[1].3, row_hash(2, &prev, &two).to_vec());
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use nbm_store::audit::{append, recent, AuditEntry};
use serde_json::json;

fn entry(n: i64) -> AuditEntry {
    AuditEntry {
        at: n,
        actor_kind: "user".into(),
        actor_id: Some(format!("u{n}")),
        event: "member.disabled".into(),
        target: Some(format!("t{n}")),
        source_ip: Some("192.0.2.1".into()),
        request_id: None,
        details: json!({}),
    }
}

#[test]
fn recent_newest_first_and_limited() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    for n in 1..=150 {
        s.write_tx(|tx| append(tx, &entry(n))).unwrap();
    }
    let rows = s.write_tx(|tx| recent(tx, 100)).unwrap();
    assert_eq!(rows.len(), 100);
    let seqs: Vec<i64> = rows.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, (51..=150).rev().collect::<Vec<_>>());
    assert_eq!(rows[0].at, 150);
    assert_eq!(rows[0].actor_kind, "user");
    assert_eq!(rows[0].actor_id.as_deref(), Some("u150"));
    assert_eq!(rows[0].event, "member.disabled");
    assert_eq!(rows[0].target.as_deref(), Some("t150"));
}

#[test]
fn recent_on_empty_is_empty() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    assert!(s.write_tx(|tx| recent(tx, 100)).unwrap().is_empty());
}

#[test]
fn recent_reads_only_user_id_from_details() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    let mut e = entry(1);
    e.details = json!({"user_id": "u9", "other": "x"});
    s.write_tx(|tx| append(tx, &e)).unwrap();
    s.write_tx(|tx| append(tx, &entry(2))).unwrap();
    let rows = s.write_tx(|tx| recent(tx, 10)).unwrap();
    assert_eq!(rows[0].member_id, None);
    assert_eq!(rows[1].member_id.as_deref(), Some("u9"));
}

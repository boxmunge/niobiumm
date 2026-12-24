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

/// Measures (not a gate) how many bytes of store each sign-in's audit row takes once
/// checkpointed: `cargo test -p nbm-store --test audit -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, run by hand"]
fn audit_bytes_per_sign_in() {
    const N: i64 = 20_000;
    let (_d, path) = fresh();
    let size = || {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let q = |sql: &str| c.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        q("PRAGMA page_count") * q("PRAGMA page_size")
    };
    let before = size();
    let mut s = admin(&path);
    // As a sign-in writes it: a member's ULID as actor and target, an IPv6 source and a
    // ULID request id, empty details.
    for batch in 0..N / 100 {
        s.write_tx(|tx| {
            for i in 0..100 {
                let n = batch * 100 + i;
                let user = format!("01jf{n:022}");
                append(
                    tx,
                    &AuditEntry {
                        at: 1_766_140_800 + n,
                        actor_kind: "user".into(),
                        actor_id: Some(user.clone()),
                        event: "signin.succeeded".into(),
                        target: Some(user),
                        source_ip: Some(format!("2001:db8:85a3::8a2e:370:{:x}", n % 65_536)),
                        request_id: Some(format!("01jg{n:022}")),
                        details: json!({}),
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    }
    drop(s);
    let per = (size() - before) / N;
    let cap = i64::try_from(nbm_store::snapshot::STORE_CAP_BYTES).unwrap();
    println!(
        "audit bytes per sign-in: {per}; sign-ins to fill the {cap}-byte cap: {}",
        cap / per
    );
}

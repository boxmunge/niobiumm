#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use nbm_store::audit::{append, export_after, AuditEntry, ChainBreak, ExportRange};
use serde_json::json;
use std::path::Path;

fn entry(n: i64) -> AuditEntry {
    AuditEntry {
        at: n,
        actor_kind: if n % 2 == 0 { "admin_socket" } else { "user" }.into(),
        actor_id: Some(format!("u{n}")),
        event: "member.disabled".into(),
        target: Some(format!("t{n}")),
        source_ip: None,
        request_id: Some(format!("r{n}")),
        details: json!({"n": n}),
    }
}

fn seeded() -> (tempfile_dir::Dir, std::path::PathBuf) {
    let (d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|tx| {
        for n in 1..=5 {
            append(tx, &entry(n))?;
        }
        Ok(())
    })
    .unwrap();
    (d, path)
}

fn raw(path: &Path, sql: &str) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute(sql, [])
        .unwrap();
}

fn run(path: &Path, after: i64, max: u32) -> (Vec<i64>, Result<ExportRange, ChainBreak>) {
    let mut s = admin(path);
    let mut seen = vec![];
    let r = s
        .write_tx(|tx| {
            export_after(tx, after, max, &mut |row| {
                assert_eq!(row.entry.at, row.seq);
                seen.push(row.seq);
                Ok(())
            })
        })
        .unwrap();
    (seen, r)
}

fn range(records: u32, first: Option<i64>, last: Option<i64>, more: bool) -> ExportRange {
    ExportRange {
        records,
        first_seq: first,
        last_seq: last,
        more,
    }
}

#[test]
fn export_streams_verified_rows_in_order() {
    let (_d, p) = seeded();
    let (seen, r) = run(&p, 0, 10);
    assert_eq!(seen, vec![1, 2, 3, 4, 5]);
    assert_eq!(r.unwrap(), range(5, Some(1), Some(5), false));
}

#[test]
fn export_after_anchors_on_that_row() {
    let (_d, p) = seeded();
    let (seen, r) = run(&p, 2, 10);
    assert_eq!(seen, vec![3, 4, 5]);
    assert_eq!(r.unwrap(), range(3, Some(3), Some(5), false));
}

#[test]
fn export_caps_and_reports_more() {
    let (_d, p) = seeded();
    let (seen, r) = run(&p, 0, 3);
    assert_eq!(seen, vec![1, 2, 3]);
    assert_eq!(r.unwrap(), range(3, Some(1), Some(3), true));
    let (seen, r) = run(&p, 3, 3);
    assert_eq!(seen, vec![4, 5]);
    assert_eq!(r.unwrap(), range(2, Some(4), Some(5), false));
}

#[test]
fn export_beyond_last_is_empty() {
    let (_d, p) = seeded();
    let (seen, r) = run(&p, 9, 10);
    assert!(seen.is_empty());
    assert_eq!(r.unwrap(), range(0, None, None, false));
}

#[test]
fn edited_details_breaks_at_that_row() {
    let (_d, p) = seeded();
    raw(&p, "UPDATE audit SET details='{\"x\":1}' WHERE seq=3");
    let (seen, r) = run(&p, 0, 10);
    assert_eq!(seen, vec![1, 2]);
    assert_eq!(
        r.unwrap_err(),
        ChainBreak {
            seq: 3,
            reason: "hash does not match the record"
        }
    );
}

#[test]
fn deleted_row_breaks_at_the_next() {
    let (_d, p) = seeded();
    raw(&p, "DELETE FROM audit WHERE seq=3");
    let (seen, r) = run(&p, 0, 10);
    assert_eq!(seen, vec![1, 2]);
    assert_eq!(
        r.unwrap_err(),
        ChainBreak {
            seq: 4,
            reason: "seq is not contiguous"
        }
    );
}

#[test]
fn deleted_anchor_breaks_at_first_row_beyond() {
    let (_d, p) = seeded();
    raw(&p, "DELETE FROM audit WHERE seq=3");
    let (seen, r) = run(&p, 3, 10);
    assert!(seen.is_empty());
    assert_eq!(
        r.unwrap_err(),
        ChainBreak {
            seq: 4,
            reason: "the record before it is missing"
        }
    );
}

#[test]
fn changed_prev_hash_breaks() {
    let (_d, p) = seeded();
    raw(&p, "UPDATE audit SET prev_hash=zeroblob(32) WHERE seq=3");
    let (_, r) = run(&p, 0, 10);
    assert_eq!(
        r.unwrap_err(),
        ChainBreak {
            seq: 3,
            reason: "prev_hash differs from the previous record's hash"
        }
    );
}

#[test]
fn non_json_details_breaks() {
    let (_d, p) = seeded();
    raw(&p, "UPDATE audit SET details='not json' WHERE seq=2");
    let (seen, r) = run(&p, 0, 10);
    assert_eq!(seen, vec![1]);
    assert_eq!(
        r.unwrap_err(),
        ChainBreak {
            seq: 2,
            reason: "details is not JSON"
        }
    );
}

#[test]
fn break_is_skippable_with_after_seq() {
    let (_d, p) = seeded();
    raw(&p, "UPDATE audit SET details='{\"x\":1}' WHERE seq=3");
    let (seen, r) = run(&p, 3, 10);
    assert_eq!(seen, vec![4, 5]);
    assert_eq!(r.unwrap(), range(2, Some(4), Some(5), false));
}

#[test]
fn invalid_utf8_text_breaks_at_that_row() {
    let (_d, p) = seeded();
    raw(&p, "UPDATE audit SET event=CAST(x'ff' AS TEXT) WHERE seq=4");
    let (seen, r) = run(&p, 0, 10);
    assert_eq!(seen, vec![1, 2, 3]);
    assert_eq!(
        r.unwrap_err(),
        ChainBreak {
            seq: 4,
            reason: "a text column is not valid UTF-8"
        }
    );
}

#[test]
fn malformed_anchor_hash_breaks_after_it_so_after_seq_progresses() {
    let (_d, p) = seeded();
    let c = rusqlite::Connection::open(&p).unwrap();
    c.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    c.execute("UPDATE audit SET hash=zeroblob(31) WHERE seq=3", [])
        .unwrap();
    drop(c);
    // The malformed row itself is reported at 3 ...
    let (seen, r) = run(&p, 2, 10);
    assert!(seen.is_empty());
    let b = r.unwrap_err();
    assert_eq!((b.seq, b.reason), (3, "a hash is not 32 bytes"));
    // ... and following that seq as after_seq reports a break strictly after it.
    let (seen, r) = run(&p, 3, 10);
    assert!(seen.is_empty());
    let b = r.unwrap_err();
    assert_eq!(b.seq, 4);
    assert_eq!(b.reason, "the record before it has a malformed hash");
    // Following that again gets past it: row 4 is a sound anchor.
    let (seen, r) = run(&p, b.seq, 10);
    assert_eq!(seen, vec![5]);
    assert_eq!(r.unwrap(), range(1, Some(5), Some(5), false));
}

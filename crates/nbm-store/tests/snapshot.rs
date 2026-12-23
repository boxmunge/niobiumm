#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use nbm_store::snapshot::write_snapshot;
use nbm_store::{meta, open_store, outbox, Head, OpenMode, StoreError, STORE_SCHEMA};
use std::os::unix::fs::PermissionsExt;

const G: [u8; 32] = [7; 32];
const NEW_G: [u8; 32] = [0x77; 32];

fn seed(src: &mut nbm_store::Store) {
    src.write_tx(|tx| {
        for n in 0..3u8 {
            tx.execute(
                "INSERT INTO users VALUES (?1, ?2, 'n', 'active', 0, 1, 1)",
                rusqlite::params![format!("u{n}"), vec![n; 16]],
            )
            .unwrap();
        }
        outbox::stage(tx, b"{}")?;
        meta::set_journal_head(
            tx,
            Head {
                seq: 4,
                hash: [3; 32],
            },
        )
    })
    .unwrap();
}

fn count(s: &mut nbm_store::Store, table: &str) -> i64 {
    s.read_tx(|tx| {
        Ok(tx
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap())
    })
    .unwrap()
}

#[test]
fn snapshot_copy_has_new_identity_and_same_rows() {
    let (d, path) = fresh();
    let mut src = admin(&path);
    seed(&mut src);
    let dest = d.path().join("snap.sqlite");
    let head = Head {
        seq: 5,
        hash: [9; 32],
    };
    let out = write_snapshot(&src, &dest, NEW_G, Some(head)).unwrap();
    assert_eq!(out.store_schema, STORE_SCHEMA);
    let mut copy = open_store(&dest, &realm(), OpenMode::Admin).unwrap();
    let m = copy.read_tx(meta::get).unwrap();
    assert_eq!(m.data_generation, NEW_G);
    assert_eq!(m.attested_head, Some(head));
    assert_eq!(
        m.journal_head,
        Head {
            seq: 4,
            hash: [3; 32]
        }
    );
    assert_eq!(count(&mut copy, "users"), 3);
    assert_eq!(count(&mut copy, "journal_outbox"), 1);
    let s = src.read_tx(meta::get).unwrap();
    assert_eq!(s.data_generation, G);
    assert!(s.attested_head.is_none());
}

#[test]
fn snapshot_copy_is_one_file() {
    let (d, path) = fresh();
    let src = admin(&path);
    let dest = d.path().join("snap.sqlite");
    write_snapshot(&src, &dest, NEW_G, None).unwrap();
    assert!(!d.path().join("snap.sqlite-wal").exists());
    assert!(!d.path().join("snap.sqlite-shm").exists());
    let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
    // Header bytes 18 and 19 are 2 in WAL mode: admin opens the copy where it is put back.
    let header = std::fs::read(&dest).unwrap();
    assert_eq!(header.get(18..20), Some(&[2u8, 2][..]));
    drop(src);
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&dest, &path).unwrap();
    open_store(&path, &realm(), OpenMode::Admin).unwrap();
}

#[test]
fn snapshot_attested_none_clears_it() {
    let (d, path) = fresh();
    let src = admin(&path);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE meta SET attested_head_seq = 2, attested_head_hash = zeroblob(32)",
            [],
        )
        .unwrap();
    let dest = d.path().join("snap.sqlite");
    write_snapshot(&src, &dest, NEW_G, None).unwrap();
    let copy = open_store(&dest, &realm(), OpenMode::Admin).unwrap();
    assert!(copy.read_tx(meta::get).unwrap().attested_head.is_none());
}

#[test]
fn snapshot_refuses_existing_dest() {
    let (d, path) = fresh();
    let src = admin(&path);
    let dest = d.path().join("snap.sqlite");
    std::fs::write(&dest, b"keep me").unwrap();
    assert!(matches!(
        write_snapshot(&src, &dest, NEW_G, None),
        Err(StoreError::Io { .. })
    ));
    assert_eq!(std::fs::read(&dest).unwrap(), b"keep me");
}

#[test]
fn snapshot_of_tampered_schema_refused() {
    let (d, path) = fresh();
    let src = admin(&path);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TRIGGER evil AFTER INSERT ON users BEGIN SELECT 1; END;")
        .unwrap();
    let dest = d.path().join("snap.sqlite");
    assert!(matches!(
        write_snapshot(&src, &dest, NEW_G, None),
        Err(StoreError::Tampered(_))
    ));
    assert!(!dest.exists());
}

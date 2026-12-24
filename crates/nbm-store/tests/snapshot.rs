#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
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

/// SQLite's WAL checksum over `data`, continuing from `s`.
fn wal_sum(mut s: (u32, u32), data: &[u8], big: bool) -> (u32, u32) {
    for pair in data.as_chunks::<8>().0 {
        let word = |b: &[u8]| {
            let a: [u8; 4] = b.try_into().unwrap();
            if big {
                u32::from_be_bytes(a)
            } else {
                u32::from_le_bytes(a)
            }
        };
        s.0 = s.0.wrapping_add(word(&pair[..4])).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(word(&pair[4..])).wrapping_add(s.0);
    }
    s
}

/// Rewrites the `-wal` so its last commit frame says the database has `pages` pages,
/// with every checksum made again, as another writer of the `-wal` could.
fn claim_pages(wal: &std::path::Path, pages: u32) {
    let mut w = std::fs::read(wal).unwrap();
    let magic = u32::from_be_bytes(w[0..4].try_into().unwrap());
    let big = magic & 1 == 1;
    let size = usize::try_from(u32::from_be_bytes(w[8..12].try_into().unwrap())).unwrap();
    let mut sum = (
        u32::from_be_bytes(w[24..28].try_into().unwrap()),
        u32::from_be_bytes(w[28..32].try_into().unwrap()),
    );
    let frame = 24 + size;
    let frames = (w.len() - 32) / frame;
    let last_commit = (0..frames)
        .rfind(|i| w[32 + i * frame + 4..32 + i * frame + 8] != [0; 4])
        .unwrap();
    for i in 0..=last_commit {
        let at = 32 + i * frame;
        if i == last_commit {
            w[at + 4..at + 8].copy_from_slice(&pages.to_be_bytes());
        }
        // Page 1's own size field must not contradict the claim.
        if w[at..at + 4] == 1u32.to_be_bytes() {
            w[at + 24 + 28..at + 24 + 32].fill(0);
        }
        sum = wal_sum(sum, &w[at..at + 8], big);
        sum = wal_sum(sum, &w[at + 24..at + frame], big);
        w[at + 16..at + 20].copy_from_slice(&sum.0.to_be_bytes());
        w[at + 20..at + 24].copy_from_slice(&sum.1.to_be_bytes());
    }
    std::fs::write(wal, w).unwrap();
}

fn is_too_large(r: &Result<nbm_store::snapshot::SnapshotCopy, StoreError>) -> bool {
    matches!(r, Err(StoreError::Refused(e)) if e.code == nbm_types::ErrorCode::StoreTooLarge
        && e.field.as_deref() == Some("/args/realm")
        && e.message.contains(&nbm_store::snapshot::STORE_CAP_BYTES.to_string()))
}

/// A store whose `-wal` says it has more pages than a store is copied up to is refused,
/// for good (`store_too_large`, naming the cap), before anything is copied.
#[test]
fn a_store_claiming_more_pages_than_the_cap_is_refused_before_copying() {
    let (d, live) = fresh();
    let path = d.path().join("copy.sqlite");
    let side = |p: &std::path::Path, s: &str| {
        let mut o = p.as_os_str().to_owned();
        o.push(s);
        std::path::PathBuf::from(o)
    };
    {
        // A store and its -wal as a writer left them, copied while the writer is open.
        let c = rusqlite::Connection::open(&live).unwrap();
        c.execute_batch("PRAGMA wal_autocheckpoint = 0; UPDATE meta SET journal_head_seq = 1;")
            .unwrap();
        std::fs::copy(&live, &path).unwrap();
        std::fs::copy(side(&live, "-wal"), side(&path, "-wal")).unwrap();
    }
    let cap_pages = u32::try_from(nbm_store::snapshot::STORE_CAP_BYTES / 4096).unwrap();
    claim_pages(&side(&path, "-wal"), cap_pages + 1);
    let mut main = std::fs::read(&path).unwrap();
    main[28..32].fill(0);
    std::fs::write(&path, main).unwrap();
    let src = admin(&path);
    let dest = d.path().join("snap.sqlite");
    let r = write_snapshot(&src, &dest, NEW_G, None);
    assert!(is_too_large(&r), "{r:?}");
    assert!(!dest.exists());
}

/// A main file extended past the cap, after more separate runs of data than a measure of
/// its data would walk: its page count alone decides, so it is refused before any copy.
#[test]
fn a_main_file_extended_past_the_cap_is_refused_before_copying() {
    use std::os::unix::fs::FileExt;
    let (d, path) = fresh();
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let start = f.metadata().unwrap().len().next_multiple_of(1 << 20) + (1 << 20);
    for i in 0..4_200u64 {
        f.write_all_at(&[7u8; 4096], start + (i << 20)).unwrap();
    }
    f.set_len(nbm_store::snapshot::STORE_CAP_BYTES + (1 << 20))
        .unwrap();
    // Header bytes 28..32 zero: SQLite takes the page count from the file's length.
    f.write_all_at(&[0; 4], 28).unwrap();
    drop(f);
    let src = admin(&path);
    let dest = d.path().join("snap.sqlite");
    let r = write_snapshot(&src, &dest, NEW_G, None);
    assert!(is_too_large(&r), "{r:?}");
    assert!(!dest.exists());
}

/// Admin's lock on a store holds across a copy: another process that opens and closes the
/// store afterwards is not its last connection, so it leaves the `-wal` admin's connection
/// uses where it is.
#[test]
fn admins_lock_holds_across_a_copy() {
    if let Some(path) = std::env::var_os("NBM_SECOND_PROCESS_STORE") {
        // The second process: open the store as front does, read, close.
        let c = rusqlite::Connection::open(std::path::PathBuf::from(path)).unwrap();
        let _: i64 = c
            .query_row("SELECT count(rowid) FROM users", [], |r| r.get(0))
            .unwrap();
        drop(c);
        return;
    }
    let (d, path) = fresh();
    let mut src = admin(&path);
    seed(&mut src);
    let wal = {
        let mut o = path.as_os_str().to_owned();
        o.push("-wal");
        std::path::PathBuf::from(o)
    };
    assert!(wal.exists());
    write_snapshot(&src, &d.path().join("snap.sqlite"), NEW_G, None).unwrap();
    let ok = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "admins_lock_holds_across_a_copy",
            "--exact",
            "--test-threads",
            "1",
        ])
        .env("NBM_SECOND_PROCESS_STORE", &path)
        .status()
        .unwrap();
    assert!(ok.success());
    assert!(
        wal.exists(),
        "the other process took the store for its last connection"
    );
    src.read_tx(meta::get).unwrap();
}

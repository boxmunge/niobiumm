//! A store's `-wal` and `-shm` are made by admin and never removed while the store is in
//! place: in the sticky store directory (`fs.protected_regular=2`) admin could not open, for
//! writing, a side file `front` had made. The two-user proof is in the container suite.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::{open_store, outbox, OpenMode, StoreError};
use std::path::{Path, PathBuf};

fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn sides_exist(path: &Path) -> [bool; 2] {
    ["-wal", "-shm"].map(|s| side(path, s).symlink_metadata().is_ok())
}

#[test]
fn front_never_opens_a_store_whose_side_files_admin_has_not_made() {
    let (_d, path) = fresh();
    assert_eq!(sides_exist(&path), [false, false]);
    let r = open_store(&path, &realm(), OpenMode::Front);
    assert!(
        matches!(&r, Err(StoreError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound),
        "{r:?}"
    );
    // Front made neither file.
    assert_eq!(sides_exist(&path), [false, false]);
    // Once admin has opened the store, the same front open succeeds and writes.
    drop(admin(&path));
    assert_eq!(sides_exist(&path), [true, true]);
    let mut f = open_store(&path, &realm(), OpenMode::Front).unwrap();
    f.write_tx(|tx| outbox::stage(tx, br#"{"event":"session.ended"}"#))
        .unwrap();
}

#[test]
fn front_refuses_a_side_file_that_is_not_a_regular_file() {
    let (_d, path) = fresh();
    drop(admin(&path));
    let wal = side(&path, "-wal");
    std::fs::remove_file(&wal).unwrap();
    std::os::unix::fs::symlink("elsewhere", &wal).unwrap();
    let r = open_store(&path, &realm(), OpenMode::Front);
    assert!(
        matches!(&r, Err(StoreError::Tampered(m)) if m.contains("-wal")),
        "{r:?}"
    );
}

#[test]
fn no_close_removes_the_side_files_and_committed_frames_survive() {
    let (_d, path) = fresh();
    let mut a = admin(&path);
    a.write_tx(|tx| outbox::stage(tx, br#"{"event":"a"}"#))
        .unwrap();
    let wal = side(&path, "-wal");
    let ino = |p: &Path| std::os::unix::fs::MetadataExt::ino(&p.symlink_metadata().unwrap());
    let (wal_ino, shm_ino) = (ino(&wal), ino(&side(&path, "-shm")));
    // Admin closes last: no checkpoint, no unlink; the frame stays in the -wal.
    drop(a);
    assert_eq!(sides_exist(&path), [true, true]);
    assert!(wal.metadata().unwrap().len() > 0);
    // Front writes and closes last: the same files are still there.
    let mut f = open_store(&path, &realm(), OpenMode::Front).unwrap();
    f.write_tx(|tx| outbox::stage(tx, br#"{"event":"f"}"#))
        .unwrap();
    drop(f);
    assert_eq!((ino(&wal), ino(&side(&path, "-shm"))), (wal_ino, shm_ino));
    // A failed admin open (a schema admin refuses) leaves them too.
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .unwrap();
    raw.execute_batch("CREATE TABLE extra(x)").unwrap();
    drop(raw);
    assert!(wal.metadata().unwrap().len() > 0);
    assert!(open_store(&path, &realm(), OpenMode::Admin).is_err());
    // The failed open kept the frames for the caller to look at.
    assert!(wal.metadata().unwrap().len() > 0);
    assert_eq!((ino(&wal), ino(&side(&path, "-shm"))), (wal_ino, shm_ino));
    raw_drop_extra(&path);
    let a = admin(&path);
    assert_eq!(a.read_tx(|tx| outbox::read(tx, 10)).unwrap().len(), 2);
}

/// Undoes the schema change, keeping the side files.
fn raw_drop_extra(path: &Path) {
    let raw = rusqlite::Connection::open(path).unwrap();
    raw.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .unwrap();
    raw.execute_batch("DROP TABLE extra").unwrap();
}

#[test]
fn an_explicit_truncate_leaves_the_main_file_standing_alone() {
    let (_d, path) = fresh();
    let mut a = admin(&path);
    a.write_tx(|tx| outbox::stage(tx, br#"{"event":"a"}"#))
        .unwrap();
    a.checkpoint_truncate().unwrap();
    drop(a);
    assert_eq!(side(&path, "-wal").metadata().unwrap().len(), 0);
    // A front reader holding a snapshot keeps a later truncate from finishing: it fails.
    let mut a = admin(&path);
    let f = open_store(&path, &realm(), OpenMode::Front).unwrap();
    let reading = f.read_tx(|tx| {
        // The read starts the snapshot, which predates admin's frame below.
        outbox::read(tx, 10)?;
        a.write_tx(|w| outbox::stage(w, br#"{"event":"b"}"#))
            .unwrap();
        let budget = std::time::Duration::from_millis(300);
        Ok(nbm_store::within(budget, || a.checkpoint_truncate()))
    });
    assert!(reading.unwrap().is_err());
    drop(a);
    assert!(side(&path, "-wal").metadata().unwrap().len() > 0);
}

#[test]
fn a_side_file_with_another_name_is_refused_by_both_roles() {
    let (_d, path) = fresh();
    drop(admin(&path));
    let other = path.with_file_name("elsewhere");
    std::fs::hard_link(side(&path, "-shm"), &other).unwrap();
    for mode in [OpenMode::Admin, OpenMode::Front] {
        let r = open_store(&path, &realm(), mode);
        assert!(
            matches!(&r, Err(StoreError::Tampered(m)) if m.contains("(2 names)")),
            "{r:?}"
        );
    }
    std::fs::remove_file(&other).unwrap();
    drop(open_store(&path, &realm(), OpenMode::Front).unwrap());
}

#[test]
fn a_wal_grown_past_the_kept_length_is_cut_back_in_place_after_a_checkpoint() {
    use std::os::unix::fs::MetadataExt;
    let (_d, path) = fresh();
    let mut a = admin(&path);
    let wal = side(&path, "-wal");
    let (ino, uid) = {
        let m = wal.symlink_metadata().unwrap();
        (m.ino(), m.uid())
    };
    // A reader holds the -wal while one transaction writes more than the kept length.
    let reader = nbm_testkit::raw_store(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(rowid) FROM meta;")
        .unwrap();
    let row = vec![b'x'; 256 << 10];
    a.write_tx(|tx| {
        for _ in 0..300 {
            outbox::stage(tx, &row)?;
        }
        Ok(())
    })
    .unwrap();
    drop(reader);
    let kept = u64::try_from(nbm_store::side_files::WAL_KEPT_BYTES).unwrap();
    assert!(wal.metadata().unwrap().len() > kept);
    // Every frame moved; the next writer starts the -wal again and cuts it back.
    a.write_tx(|tx| outbox::read(tx, 1).map(drop)).unwrap();
    let raw = nbm_testkit::raw_store(&path).unwrap();
    raw.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
        .unwrap();
    drop(raw);
    a.write_tx(|tx| outbox::stage(tx, b"{}").map(drop)).unwrap();
    let m = wal.symlink_metadata().unwrap();
    assert!(m.len() <= kept, "{}", m.len());
    assert_eq!((m.ino(), m.uid()), (ino, uid));
}

#[test]
fn a_symlinked_main_file_beside_frames_reads_tampered() {
    let (_d, path) = fresh();
    let mut a = admin(&path);
    a.write_tx(|tx| outbox::stage(tx, b"{}").map(drop)).unwrap();
    drop(a);
    assert!(side(&path, "-wal").metadata().unwrap().len() > 0);
    let aside = path.with_extension("orig");
    std::fs::rename(&path, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    let r = nbm_store::wal_guard::refuse_foreign_wal(&path, &realm(), Some([7; 32]));
    assert!(
        matches!(&r, Err(StoreError::Tampered(m)) if m.contains("not a regular file")),
        "{r:?}"
    );
    let r = nbm_store::cut_checkpoint::main_file_meta(&path, &realm());
    assert!(matches!(&r, Err(StoreError::Tampered(_))), "{r:?}");
}

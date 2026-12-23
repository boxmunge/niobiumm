//! In a store directory with the sticky bit, `front` can't remove a `-wal` or `-shm` that
//! `admin` made, and the other way round for any version that doesn't own the directory.
//! The last connection to close then checkpoints and leaves both files where they are: the
//! close still succeeds, and the store opens and reads the same afterwards in both modes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::*;
use nbm_store::{open_store, outbox, OpenMode};
use std::os::unix::fs::PermissionsExt;

fn sidecar(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    s.into()
}

#[test]
fn a_store_closes_cleanly_when_its_wal_and_shm_cannot_be_removed() {
    let (d, path) = fresh();
    let mode = |m| std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(m));
    let mut c = rusqlite::Connection::open(&path).unwrap();
    let tx = c.transaction().unwrap();
    outbox::stage(&tx, br#"{"event":"session.ended"}"#).unwrap();
    tx.commit().unwrap();
    assert!(sidecar(&path, "-wal").exists() && sidecar(&path, "-shm").exists());
    // Nothing may be removed from the directory now, as under the sticky bit.
    mode(0o500).unwrap();
    let closed = c.close().map_err(|(_, e)| e);
    mode(0o700).unwrap();
    closed.unwrap();
    assert!(sidecar(&path, "-wal").exists() && sidecar(&path, "-shm").exists());

    let s = open_store(&path, &realm(), OpenMode::Admin).unwrap();
    assert_eq!(s.read_tx(|tx| outbox::read(tx, 10)).unwrap().len(), 1);
    let mut f = open_store(&path, &realm(), OpenMode::Front).unwrap();
    f.write_tx(|tx| outbox::stage(tx, br#"{"event":"session.ended"}"#))
        .unwrap();
    assert_eq!(s.read_tx(|tx| outbox::read(tx, 10)).unwrap().len(), 2);
}

#![allow(clippy::unwrap_used)]
use super::*;
use crate::open::sidecar;
use crate::wal_guard::{main_file_generation, refuse_foreign_wal};
use crate::{create_store_at, meta, migrate, open_store, OpenMode, STORE_SCHEMA};
use nbm_testkit::wal::{committed_pages, cut_checkpoint_after};
use std::fs;
use std::path::PathBuf;

const ID: &str = "rlm_01jf0000000000000000000000";
const GEN: [u8; 32] = [1; 32];

fn id() -> RealmId {
    RealmId::parse(ID).unwrap()
}

/// A store one schema behind, migrated with the migration's frames left in the `-wal` (the
/// connection is leaked, as a crash leaves it), then a checkpoint cut short after page 1.
fn migrated_then_cut(dir: &Path) -> PathBuf {
    let path = fs::canonicalize(dir).unwrap().join(format!("{ID}.sqlite"));
    create_store_at(&path, &id(), GEN, STORE_SCHEMA - 1).unwrap();
    let mut store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    store
        .conn()
        .execute_batch("PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    migrate(&mut store).unwrap();
    std::mem::forget(store);
    let pages = committed_pages(&path);
    assert!(
        pages.contains_key(&1) && pages.contains_key(&2),
        "{:?}",
        pages.keys()
    );
    cut_checkpoint_after(&path, 1);
    path
}

#[test]
fn a_checkpoint_cut_short_is_finished_and_the_store_reads_whole() {
    let d = tempfile::tempdir().unwrap();
    let path = migrated_then_cut(d.path());
    // On its own the main file can't be read as a store, however long one waits: page 1
    // already names pages the checkpoint had not written. Every opener that checks the
    // main file first (front included) refuses it.
    assert!(main_file_generation(&path, &id()).is_err());
    assert!(refuse_foreign_wal(&path, &id(), Some(GEN)).is_err());
    // Its meta row still says whose store it is.
    assert_eq!(main_file_meta(&path, &id()).unwrap().generation, GEN);
    assert!(finish_cut_checkpoint(&path, &id(), &[GEN]).unwrap());
    // The main file alone is whole again.
    assert_eq!(main_file_generation(&path, &id()).unwrap(), GEN);
    refuse_foreign_wal(&path, &id(), Some(GEN)).unwrap();
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    assert_eq!(store.read_tx(meta::get).unwrap().store_schema, STORE_SCHEMA);
}

#[test]
fn a_main_file_whose_meta_row_carries_no_trusted_generation_is_left_as_it_is() {
    let d = tempfile::tempdir().unwrap();
    let path = migrated_then_cut(d.path());
    let wal = sidecar(&path, "-wal");
    let (main, frames) = (fs::read(&path).unwrap(), fs::read(&wal).unwrap());
    assert!(!finish_cut_checkpoint(&path, &id(), &[[2; 32]]).unwrap());
    assert_eq!(fs::read(&path).unwrap(), main);
    assert_eq!(fs::read(&wal).unwrap(), frames);
}

#[test]
fn a_main_file_whose_meta_row_cannot_be_read_is_a_read_error() {
    let d = tempfile::tempdir().unwrap();
    let path = migrated_then_cut(d.path());
    let mut bytes = fs::read(&path).unwrap();
    bytes.iter_mut().skip(4096).for_each(|b| *b = 0xA5);
    fs::write(&path, bytes).unwrap();
    let e = finish_cut_checkpoint(&path, &id(), &[GEN]).unwrap_err();
    assert!(matches!(e, StoreError::Io { .. }), "{e}");
}

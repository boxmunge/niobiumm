#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]
use nbm_store::{create_store, OpenMode, Store};
use nbm_types::RealmId;
use std::path::PathBuf;

pub const REALM: &str = "rlm_01jf0000000000000000000000";
pub const OTHER: &str = "rlm_01jf0000000000000000000001";

pub fn realm() -> RealmId {
    RealmId::parse(REALM).unwrap()
}

pub fn fresh() -> (tempfile_dir::Dir, PathBuf) {
    let dir = tempfile_dir::Dir::new();
    let path = dir.path().join("store.sqlite");
    create_store(&path, &realm(), [7u8; 32]).unwrap();
    (dir, path)
}

#[cfg(feature = "test-hooks")]
/// A store at schema v1, before any migration.
pub fn fresh_v1() -> (tempfile_dir::Dir, PathBuf) {
    fresh_at(1)
}

#[cfg(feature = "test-hooks")]
/// A store built at schema `version`, as the binary that shipped that schema built it.
pub fn fresh_at(version: u32) -> (tempfile_dir::Dir, PathBuf) {
    let dir = tempfile_dir::Dir::new();
    let path = dir.path().join("store.sqlite");
    nbm_store::create_store_at(&path, &realm(), [7u8; 32], version).unwrap();
    (dir, path)
}

pub fn admin(path: &std::path::Path) -> Store {
    nbm_store::open_store(path, &realm(), OpenMode::Admin).unwrap()
}

/// A front connection, after an admin open (whatever its outcome) has made the `-wal` and
/// `-shm` front needs.
pub fn front(path: &std::path::Path) -> Store {
    drop(nbm_store::open_store(path, &realm(), OpenMode::Admin));
    nbm_store::open_store(path, &realm(), OpenMode::Front).unwrap()
}

/// Minimal self-cleaning temp dir (no extra dependency).
pub mod tempfile_dir {
    use std::path::{Path, PathBuf};
    pub struct Dir(PathBuf);
    impl Dir {
        pub fn new() -> Self {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).unwrap();
            let p = std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!("nbm-store-{}", u64::from_le_bytes(b)));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

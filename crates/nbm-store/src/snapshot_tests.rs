#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn written_bytes_count_as_data() {
    let d = tempfile::tempdir().unwrap();
    let dense = d.path().join("dense");
    fs::write(&dense, vec![7u8; 64 * 1024]).unwrap();
    assert_eq!(data_bytes(&dense).unwrap(), 64 * 1024);
    assert_eq!(data_bytes(&d.path().join("absent")).unwrap(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn holes_count_as_no_data() {
    use std::io::Write;
    let d = tempfile::tempdir().unwrap();
    let sparse = d.path().join("sparse");
    let mut f = fs::File::create(&sparse).unwrap();
    f.write_all(&[7u8; 4096]).unwrap();
    f.set_len(8 << 20).unwrap();
    drop(f);
    assert!(data_bytes(&sparse).unwrap() < 1 << 20);
}

/// A store on a filesystem that compresses its files takes far less disk space than its
/// length, yet holds every page: it is exported. (macOS compresses a file on request.)
#[cfg(target_os = "macos")]
#[test]
fn a_store_that_takes_little_disk_space_for_its_length_is_exported() {
    use crate::{create_store, open_store, OpenMode};
    use std::os::unix::fs::MetadataExt;
    const ID: &str = "rlm_01jf0000000000000000000000";
    let id = || nbm_types::RealmId::parse(ID).unwrap();
    let d = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(d.path()).unwrap();
    let plain = dir.join("plain.sqlite");
    create_store(&plain, &id(), [1; 32]).unwrap();
    let path = dir.join(format!("{ID}.sqlite"));
    let ok = std::process::Command::new("ditto")
        .arg("--hfsCompression")
        .arg(&plain)
        .arg(&path)
        .status()
        .unwrap();
    assert!(ok.success());
    let m = fs::metadata(&path).unwrap();
    assert!(
        m.blocks() * 512 * 4 < m.len(),
        "the copy is not compressed: {} blocks for {} bytes",
        m.blocks(),
        m.len()
    );
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let dest = dir.join("snap.sqlite");
    write_snapshot(&store, &dest, [2; 32], None).unwrap();
}

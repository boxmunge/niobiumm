#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn written_bytes_count_as_data() {
    let d = tempfile::tempdir().unwrap();
    let dense = d.path().join("dense");
    fs::write(&dense, vec![7u8; 64 * 1024]).unwrap();
    assert_eq!(data_bytes(&dense, Rest::Data).unwrap(), 64 * 1024);
    assert_eq!(data_bytes(&d.path().join("absent"), Rest::Data).unwrap(), 0);
}

/// Runs `f` on its own thread and gives up on it after a few seconds.
fn within_seconds<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(f()).unwrap());
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap()
}

#[test]
fn a_fifo_is_refused_without_being_read() {
    let d = tempfile::tempdir().unwrap();
    let fifo = d.path().join("s.sqlite-wal");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let measured = within_seconds({
        let fifo = fifo.clone();
        move || data_bytes(&fifo, Rest::Data)
    });
    assert!(matches!(measured, Err(StoreError::Tampered(_))));
    let held = within_seconds(move || held_bytes(&fifo));
    assert!(matches!(held, Err(StoreError::Tampered(_))));
}

/// Past the extent limit the rest of the file counts as data, so a file of many small
/// extents is measured in a bounded number of steps and never as less than it holds.
#[test]
fn the_rest_of_a_file_past_the_extent_limit_counts_as_data() {
    use std::os::unix::fs::FileExt;
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("striped");
    let f = fs::File::create(&path).unwrap();
    // Data blocks 1 MiB apart, so every filesystem with holes keeps them as separate extents.
    for i in 0..4u64 {
        f.write_all_at(&[7u8; 4096], i << 20).unwrap();
    }
    let len = (3u64 << 20) + 4096;
    let all = data_bytes_within(&path, usize::MAX, Rest::Data).unwrap();
    let capped = data_bytes_within(&path, 2, Rest::Data).unwrap();
    let low = data_bytes_within(&path, 2, Rest::NoData).unwrap();
    assert!(capped >= all);
    assert!(low <= all);
    if all < len {
        // Holes are reported: after two extents the rest, from the second one's end on, is
        // data, or none.
        assert!(capped > all, "{capped} vs {all}");
        assert!(capped <= len);
        assert_eq!(low, 2 * 4096);
    }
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
    assert!(data_bytes(&sparse, Rest::Data).unwrap() < 1 << 20);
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

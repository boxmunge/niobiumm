//! A checkpoint cut short, made on purpose: SQLite's checkpoint copies `-wal` frames into the
//! main file in page order, so a crash part-way leaves the main file with the newest
//! committed frame of every page up to some page and the old pages after it, while the
//! `-wal` keeps every frame.
use std::collections::BTreeMap;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

/// The newest committed frame of each page the `-wal` beside `store` holds.
#[must_use]
pub fn committed_pages(store: &Path) -> BTreeMap<u32, Vec<u8>> {
    let wal = std::fs::read(format!("{}-wal", store.display())).unwrap();
    assert!(wal.len() >= 32, "no -wal header beside {}", store.display());
    let page = be32(&wal, 8) as usize;
    let salts = &wal[16..24];
    let (mut pending, mut done) = (BTreeMap::new(), BTreeMap::new());
    let mut at = 32;
    while at + 24 + page <= wal.len() {
        let frame = &wal[at..at + 24 + page];
        if &frame[8..16] != salts {
            break;
        }
        pending.insert(be32(frame, 0), frame[24..].to_vec());
        if be32(frame, 4) != 0 {
            done.append(&mut pending);
        }
        at += 24 + page;
    }
    done
}

/// Writes into the main file the newest committed frame of every page up to `last_page`, as
/// a checkpoint cut short after that page leaves it. The `-wal` is left as it is.
pub fn cut_checkpoint_after(store: &Path, last_page: u32) {
    let pages = committed_pages(store);
    assert!(!pages.is_empty(), "the -wal holds no committed frame");
    let mut f = std::fs::OpenOptions::new().write(true).open(store).unwrap();
    for (n, data) in pages.range(1..=last_page) {
        f.seek(SeekFrom::Start(u64::from(n - 1) * data.len() as u64))
            .unwrap();
        f.write_all(data).unwrap();
    }
    f.sync_all().unwrap();
}

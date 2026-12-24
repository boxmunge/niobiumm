//! The `meta` row read straight from page 2 of a store's main file, without SQLite: for a
//! main file a checkpoint cut short left unreadable as a whole. `meta` is the first table the
//! first schema creates, so its root is page 2, and its one small row keeps that page a leaf.
use std::io::Read;
use std::path::Path;

/// The largest page SQLite writes.
const MAX_PAGE: usize = 65_536;

/// `(realm_id, data_generation, restore_epoch)` from the one cell of page 2, or `None` when
/// the page isn't a table leaf holding exactly one whole `meta` row, or `path` is not a
/// regular file (nothing is read from it then).
pub(crate) fn read(path: &Path) -> Option<(String, Vec<u8>, Option<i64>)> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut f = std::fs::File::from(fd);
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut header = [0u8; 100];
    f.read_exact(&mut header).ok()?;
    let size = match u16::from_be_bytes([*header.get(16)?, *header.get(17)?]) {
        1 => MAX_PAGE,
        n => usize::from(n),
    };
    if !(512..=MAX_PAGE).contains(&size) || !size.is_power_of_two() {
        return None;
    }
    let usable = size.checked_sub(usize::from(*header.get(20)?))?;
    // The rest of page 1, then page 2.
    let mut skip = vec![0u8; size.checked_sub(100)?];
    f.read_exact(&mut skip).ok()?;
    let mut page = vec![0u8; size];
    f.read_exact(&mut page).ok()?;
    row(&page, usable)
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes([
        *b.get(at)?,
        *b.get(at.checked_add(1)?)?,
    ])))
}

/// The one cell of a table leaf page (flag 13), its payload whole on the page.
fn row(page: &[u8], usable: usize) -> Option<(String, Vec<u8>, Option<i64>)> {
    if *page.first()? != 13 || be16(page, 3)? != 1 {
        return None;
    }
    let mut at = be16(page, 8)?;
    let len = usize::try_from(varint(page, &mut at)?).ok()?;
    varint(page, &mut at)?; // rowid
                            // A payload past this would spill to an overflow page; meta's row never does.
    let end = at.checked_add(len)?;
    if len > usable.checked_sub(35)? || end > usable {
        return None;
    }
    record(page.get(at..end)?)
}

/// Columns 1 (realm_id, text), 2 (data_generation, blob) and 7 (restore_epoch, integer or
/// null) of a `meta` record.
fn record(rec: &[u8]) -> Option<(String, Vec<u8>, Option<i64>)> {
    let mut at = 0;
    let header = usize::try_from(varint(rec, &mut at)?).ok()?;
    let mut types = Vec::new();
    while at < header {
        types.push(varint(rec, &mut at)?);
    }
    let mut body = header;
    let mut cols = Vec::new();
    for t in types {
        let end = body.checked_add(width(t)?)?;
        cols.push((t, rec.get(body..end)?));
        body = end;
    }
    let (t1, id) = *cols.get(1)?;
    let (t2, gen) = *cols.get(2)?;
    let (t7, epoch) = *cols.get(7)?;
    if t1 < 13 || t1 % 2 == 0 || t2 < 12 || t2 % 2 == 1 {
        return None;
    }
    let epoch = match t7 {
        0 => None,
        8 => Some(0),
        9 => Some(1),
        1..=6 => Some(int(epoch)?),
        _ => return None,
    };
    Some((String::from_utf8(id.to_vec()).ok()?, gen.to_vec(), epoch))
}

/// The body width of a serial type.
fn width(t: u64) -> Option<usize> {
    Some(match t {
        0 | 8 | 9 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => return None,
        n => usize::try_from(n.checked_sub(12)?.checked_div(2)?).ok()?,
    })
}

/// A big-endian two's-complement integer of 1 to 8 bytes.
fn int(b: &[u8]) -> Option<i64> {
    let mut full = if b.first()? & 0x80 != 0 {
        [0xff; 8]
    } else {
        [0; 8]
    };
    let from = 8usize.checked_sub(b.len())?;
    full.get_mut(from..)?.copy_from_slice(b);
    Some(i64::from_be_bytes(full))
}

/// SQLite's varint: up to nine bytes, seven bits each, the ninth all eight.
fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let x = *b.get(*at)?;
        *at = at.checked_add(1)?;
        if i == 8 {
            return Some(v.checked_shl(8)? | u64::from(x));
        }
        v = v.checked_shl(7)? | u64::from(x & 0x7f);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nbm_types::RealmId;

    #[test]
    fn the_meta_row_is_read_from_page_two() {
        let d = tempfile::tempdir().unwrap();
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let path = std::fs::canonicalize(d.path()).unwrap().join("s.sqlite");
        crate::create_store(&path, &id, [7; 32]).unwrap();
        let (rid, gen, epoch) = read(&path).unwrap();
        assert_eq!((rid, gen, epoch), (id.to_string(), vec![7; 32], None));
    }

    #[test]
    fn a_fifo_in_place_of_the_main_file_is_not_read() {
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("s.sqlite");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(read(&fifo).is_none()).unwrap());
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
    }
}

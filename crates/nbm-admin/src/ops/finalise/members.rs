//! What ties the store's member rows (`nbm_store::content`) to a finalise from check 2 to the
//! seal: `witness/<realm_id>.finalise-members`, written by admin only.
//!
//! Line `checked <hex>` holds the digest check 2 read (the snapshot's rows); steps 6–7 start
//! only on a store that still holds them. Line `replayed <restore_epoch> <hex>` holds the
//! digest steps 6–7 left, written in their transaction; the seal goes on only on a store that
//! still holds those. A finalise without the file it needs is not sealed: put the snapshot
//! back and run it again.
use crate::paths::Paths;
use crate::server::io_fail;
use nbm_store::witness::{hex32, parse_hex32};
use nbm_types::fsutil::atomic_write;
use nbm_types::{NbmError, RealmId};
use std::path::PathBuf;

const MODE: u32 = 0o600;

pub(crate) fn path(paths: &Paths, id: &RealmId) -> PathBuf {
    paths.witness_dir().join(format!("{id}.finalise-members"))
}

/// The two recorded digests; `None` where not recorded.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Recorded {
    pub checked: Option<[u8; 32]>,
    pub replayed: Option<(i64, [u8; 32])>,
}

fn parse(text: &str) -> Recorded {
    let mut out = Recorded::default();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(' ').collect();
        match parts.as_slice() {
            ["checked", hex] => out.checked = parse_hex32(hex),
            ["replayed", epoch, hex] => {
                out.replayed = epoch.parse().ok().zip(parse_hex32(hex));
            }
            _ => eprintln!("admin: a finalise members file holds a line it can't read: {line:?}"),
        }
    }
    out
}

/// What is recorded for `id`; nothing when there is no file.
///
/// # Errors
/// `internal` when the file exists but can't be read.
pub(super) fn read(paths: &Paths, id: &RealmId) -> Result<Recorded, NbmError> {
    let p = path(paths, id);
    match std::fs::read_to_string(&p) {
        Ok(text) => Ok(parse(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Recorded::default()),
        Err(e) => Err(io_fail("cannot read", &p, &e)),
    }
}

fn write(paths: &Paths, id: &RealmId, r: &Recorded) -> Result<(), NbmError> {
    let mut text = String::new();
    if let Some(d) = &r.checked {
        text.push_str(&format!("checked {}\n", hex32(d)));
    }
    if let Some((epoch, d)) = &r.replayed {
        text.push_str(&format!("replayed {epoch} {}\n", hex32(d)));
    }
    let p = path(paths, id);
    atomic_write(&p, text.as_bytes(), MODE).map_err(|e| io_fail("cannot write", &p, &e))
}

/// Records check 2's digest for a fresh finalise (anything recorded before goes).
pub(super) fn record_checked(
    paths: &Paths,
    id: &RealmId,
    digest: &[u8; 32],
) -> Result<(), NbmError> {
    let r = Recorded {
        checked: Some(*digest),
        replayed: None,
    };
    write(paths, id, &r)
}

/// Records the digest steps 6–7 leave under `epoch`, keeping check 2's.
pub(super) fn record_replayed(
    paths: &Paths,
    id: &RealmId,
    epoch: i64,
    digest: &[u8; 32],
) -> Result<(), NbmError> {
    let mut r = read(paths, id)?;
    r.replayed = Some((epoch, *digest));
    write(paths, id, &r)
}

/// Removes the file with the finalise's intent; one already gone is fine.
pub(super) fn remove(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let p = path(paths, id);
    match std::fs::remove_file(&p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_fail("cannot remove", &p, &e)),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn both_digests_round_trip() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let text = format!("checked {}\nreplayed 42 {}\n", hex32(&a), hex32(&b));
        let r = parse(&text);
        assert_eq!(r.checked, Some(a));
        assert_eq!(r.replayed, Some((42, b)));
        assert_eq!(parse(""), Recorded::default());
    }
}

//! Files in `data/realms/` named like a store that belong to no known realm. The directory
//! is shared with `front`, so the scan goes through a checked handle and is bounded: at
//! most [`SCAN_MAX`] entries are looked at and [`NAMES_MAX`] names kept, each as one
//! escaped, bounded line.
use crate::paths::Paths;
use crate::shared_dir::SharedDir;
use nbm_types::logtext::bytes_one_line;
use std::collections::BTreeSet;

/// The most directory entries one scan looks at.
pub const SCAN_MAX: usize = 4096;
/// The most stray names one scan keeps.
pub const NAMES_MAX: usize = 32;
/// How much of a name is kept.
const NAME_MAX: usize = 80;

/// What one scan found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StrayStores {
    /// The first [`NAMES_MAX`] stray names, sorted.
    pub names: Vec<String>,
    /// Stray names found beyond those.
    pub more: usize,
    /// The scan stopped at [`SCAN_MAX`] entries, so there may be others.
    pub incomplete: bool,
}

/// Scans the store directory; a directory that can't be scanned is logged and reads as
/// holding nothing stray.
#[must_use]
pub fn scan(paths: &Paths, known: &BTreeSet<String>) -> StrayStores {
    let dir = paths.stores_dir();
    let listing = match SharedDir::open(&dir).and_then(|d| d.map(|d| d.list(SCAN_MAX)).transpose())
    {
        Ok(Some(l)) => l,
        Ok(None) => return StrayStores::default(),
        Err(e) => {
            eprintln!("admin: cannot scan the store directory: {e}");
            return StrayStores::default();
        }
    };
    let mut found = StrayStores {
        incomplete: listing.more,
        ..StrayStores::default()
    };
    for name in &listing.names {
        let bytes = name.to_bytes();
        let Some(stem) = bytes.strip_suffix(b".sqlite") else {
            continue;
        };
        if std::str::from_utf8(stem).is_ok_and(|s| known.contains(s)) {
            continue;
        }
        if found.names.len() < NAMES_MAX {
            found.names.push(bytes_one_line(bytes, NAME_MAX));
        } else {
            found.more = found.more.saturating_add(1);
        }
    }
    found.names.sort();
    found
}

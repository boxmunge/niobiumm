//! The store files this process has a connection open on. Closing any descriptor of a file
//! drops every POSIX lock this process holds on it, SQLite's included, so a store's main file
//! is read outside SQLite only while no connection on it is open ([`without_connections`]),
//! and no connection opens while that read runs.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

static OPEN: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

fn open() -> MutexGuard<'static, BTreeMap<PathBuf, usize>> {
    OPEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kept for as long as a connection on its path may be open: taken before the connection
/// opens and dropped after it closes.
#[derive(Debug)]
pub(crate) struct Held(PathBuf);

impl Held {
    pub(crate) fn new(path: &Path) -> Self {
        let mut o = open();
        let n = o.entry(path.to_path_buf()).or_insert(0);
        *n = n.saturating_add(1);
        Self(path.to_path_buf())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut o = open();
        let last = o.get_mut(&self.0).is_some_and(|n| {
            *n = n.saturating_sub(1);
            *n == 0
        });
        if last {
            o.remove(&self.0);
        }
    }
}

/// Runs `f` while no connection on `path` is open in this process, and keeps one from
/// opening until `f` returns; `None`, without running `f`, while one is open.
pub(crate) fn without_connections<T>(path: &Path, f: impl FnOnce() -> T) -> Option<T> {
    let o = open();
    if o.contains_key(path) {
        return None;
    }
    let out = f();
    drop(o);
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_read_waits_for_no_connection_on_the_path() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        let held = Held::new(&a);
        let second = Held::new(&a);
        assert!(without_connections(&a, || ()).is_none());
        assert!(without_connections(&b, || ()).is_some());
        drop(held);
        assert!(without_connections(&a, || ()).is_none());
        drop(second);
        assert!(without_connections(&a, || ()).is_some());
    }

    /// A store's main file is opened outside SQLite only in the files listed here (each for a
    /// reason that keeps it off files a connection may hold), and never by admin.
    #[test]
    fn store_files_are_opened_outside_sqlite_only_where_listed() {
        const RAW: [&str; 7] = [
            "rustix::fs::open(",
            "File::open(",
            "OpenOptions::new()",
            "fs::read(",
            "File::create(",
            "fs::read_to_string(",
            "fs::write(",
        ];
        // nbm-store: the file, and why its raw opens never touch a store a connection holds.
        let listed = [
            ("config.rs", "the configuration file"),
            ("witness.rs", "witness files"),
            (
                "hot_journal.rs",
                "the -journal placeholder; to_wal's header read",
            ),
            (
                "to_wal.rs",
                "a put-back store under the realm lock, before any connection",
            ),
            (
                "open.rs",
                "create_store makes a new file before its connection",
            ),
            (
                "snapshot.rs",
                "the export copy, once its connection is closed",
            ),
            ("meta_page.rs", "only through without_connections"),
        ];
        let production = |text: &str| -> String {
            let cut = text.find("#[cfg(test)]\nmod ").unwrap_or(text.len());
            text.get(..cut).unwrap().to_owned()
        };
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut found = Vec::new();
        for entry in std::fs::read_dir(root.join("src")).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "open_conns.rs" {
                continue;
            }
            let text = production(&std::fs::read_to_string(&path).unwrap());
            if RAW.iter().any(|r| text.contains(r)) && !listed.iter().any(|(n, _)| *n == name) {
                found.push(name);
            }
        }
        let mut stack = vec![root.join("../nbm-admin/src")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let name = path.display().to_string();
                if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
                    continue;
                }
                let text = production(&std::fs::read_to_string(&path).unwrap());
                let lines: Vec<&str> = text.lines().collect();
                for (i, line) in lines.iter().enumerate() {
                    if !RAW.iter().any(|r| line.contains(r)) {
                        continue;
                    }
                    let near = lines.get(i..lines.len().min(i + 4)).unwrap().join(" ");
                    if [".store(", "wal_of(", "sidecar(", "\"-wal\"", "\"-shm\""]
                        .iter()
                        .any(|s| near.contains(s))
                    {
                        found.push(format!("{name}:{}", i + 1));
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "store files opened outside SQLite: {found:?}"
        );
    }
}

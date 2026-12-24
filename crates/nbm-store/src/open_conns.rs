//! The store files this process has a connection open on. Closing any descriptor of a file
//! drops every POSIX lock this process holds on it, SQLite's included, so a store's main file
//! is read outside SQLite only while no connection on it is open ([`without_connections`]),
//! and no connection opens while that read runs.
use crate::error::StoreError;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// How long a read outside SQLite waits for the connections open on its file to close.
const WAIT_FOR_CLOSE: Duration = Duration::from_secs(2);

/// Per path: the threads that hold a connection on it, and the thread reading it outside
/// SQLite, if one is.
#[derive(Default)]
struct Entry {
    holders: Vec<ThreadId>,
    reader: Option<ThreadId>,
}

static OPEN: Mutex<BTreeMap<PathBuf, Entry>> = Mutex::new(BTreeMap::new());
static CHANGED: Condvar = Condvar::new();

fn open() -> MutexGuard<'static, BTreeMap<PathBuf, Entry>> {
    OPEN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait(
    o: MutexGuard<'static, BTreeMap<PathBuf, Entry>>,
    left: Duration,
) -> MutexGuard<'static, BTreeMap<PathBuf, Entry>> {
    CHANGED
        .wait_timeout(o, left)
        .unwrap_or_else(PoisonError::into_inner)
        .0
}

/// Kept for as long as a connection on its path may be open: taken before the connection
/// opens and dropped after it closes. Taking it waits while another thread reads the file
/// outside SQLite, up to [`WAIT_FOR_CLOSE`].
#[derive(Debug)]
pub(crate) struct Held(PathBuf, ThreadId);

impl Held {
    /// # Errors
    /// [`busy`] when another thread still reads the file outside SQLite after the wait.
    pub(crate) fn new(path: &Path) -> Result<Self, StoreError> {
        let me = std::thread::current().id();
        let end = Instant::now().checked_add(WAIT_FOR_CLOSE);
        let mut o = open();
        while o.get(path).and_then(|e| e.reader).is_some_and(|r| r != me) {
            let left = end.map_or(Duration::ZERO, |e| {
                e.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                return Err(busy(path));
            }
            o = wait(o, left);
        }
        o.entry(path.to_path_buf()).or_default().holders.push(me);
        Ok(Self(path.to_path_buf(), me))
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut o = open();
        if let Some(e) = o.get_mut(&self.0) {
            if let Some(i) = e.holders.iter().position(|t| *t == self.1) {
                e.holders.swap_remove(i);
            }
            if e.holders.is_empty() && e.reader.is_none() {
                o.remove(&self.0);
            }
        }
        drop(o);
        CHANGED.notify_all();
    }
}

/// Runs `f` while no connection on `path` is open in this process, and keeps one from
/// opening on another thread until `f` returns (`f` itself may open one, and must close it
/// before returning). Waits up to [`WAIT_FOR_CLOSE`] for open connections to close; `None`,
/// without running `f`, when one is still open then, or at once when this thread holds one.
pub(crate) fn without_connections<T>(path: &Path, f: impl FnOnce() -> T) -> Option<T> {
    let me = std::thread::current().id();
    let end = Instant::now().checked_add(WAIT_FOR_CLOSE)?;
    let mut o = open();
    loop {
        let e = o.get(path);
        if e.and_then(|e| e.reader) == Some(me) {
            // Nested in this thread's own read: nothing else can be open.
            drop(o);
            return Some(f());
        }
        let busy = e.is_some_and(|e| e.reader.is_some() || !e.holders.is_empty());
        if !busy {
            break;
        }
        if e.is_some_and(|e| e.holders.contains(&me)) {
            return None;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        o = wait(o, left);
    }
    o.entry(path.to_path_buf()).or_default().reader = Some(me);
    drop(o);
    let out = f();
    let mut o = open();
    if let Some(e) = o.get_mut(path) {
        e.reader = None;
        if e.holders.is_empty() {
            o.remove(path);
        }
    }
    drop(o);
    CHANGED.notify_all();
    Some(out)
}

/// The refusal of a read outside SQLite while a connection on `path` stays open, or of a
/// connection while a read outside SQLite goes on (kind `WouldBlock`: read again shortly).
pub(crate) fn busy(path: &Path) -> StoreError {
    StoreError::io(
        path,
        std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "admin is reading the store, so it is not read now; it is read again on the next check",
        ),
    )
}

/// Whether `e` is [`busy`]'s refusal.
#[must_use]
pub fn is_busy(e: &StoreError) -> bool {
    matches!(e, StoreError::Io { source, .. } if source.kind() == std::io::ErrorKind::WouldBlock)
}

/// [`without_connections`] for callers outside this crate that read a store's main file
/// with a descriptor of their own (`f` must close it before returning).
///
/// # Errors
/// [`busy`] while a connection on `path` stays open.
pub fn read_outside_sqlite<T>(path: &Path, f: impl FnOnce() -> T) -> Result<T, StoreError> {
    without_connections(path, f).ok_or_else(|| busy(path))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_read_waits_for_no_connection_on_the_path() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        let held = Held::new(&a).unwrap();
        let second = Held::new(&a).unwrap();
        assert!(without_connections(&a, || ()).is_none());
        assert!(without_connections(&b, || ()).is_some());
        drop(held);
        assert!(without_connections(&a, || ()).is_none());
        drop(second);
        assert!(without_connections(&a, || ()).is_some());
    }

    #[test]
    fn a_connection_on_another_thread_waits_until_a_read_outside_sqlite_ends() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let (tx, rx) = std::sync::mpsc::channel();
        let path = a.clone();
        let reader = std::thread::spawn(move || {
            without_connections(&path, || {
                tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(200));
                Instant::now()
            })
            .unwrap()
        });
        rx.recv().unwrap();
        let held = Held::new(&a).unwrap();
        let opened = Instant::now();
        let read_ended = reader.join().unwrap();
        assert!(opened > read_ended, "the connection opened during the read");
        drop(held);
    }

    #[test]
    fn a_connection_gives_up_after_two_seconds_while_a_long_read_outside_sqlite_runs() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let (tx, rx) = std::sync::mpsc::channel();
        let path = a.clone();
        let reader = std::thread::spawn(move || {
            without_connections(&path, || {
                tx.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(4));
            })
        });
        rx.recv().unwrap();
        let started = Instant::now();
        let r = Held::new(&a);
        let waited = started.elapsed();
        assert!(r.as_ref().is_err_and(is_busy), "{r:?}");
        assert!(
            waited >= WAIT_FOR_CLOSE && waited < Duration::from_secs(3),
            "{waited:?}"
        );
        reader.join().unwrap().unwrap();
        Held::new(&a).unwrap();
    }

    #[test]
    fn a_read_waits_briefly_for_a_connection_on_another_thread_to_close() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let (tx, rx) = std::sync::mpsc::channel();
        let path = a.clone();
        let holder = std::thread::spawn(move || {
            let held = Held::new(&path).unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        rx.recv().unwrap();
        assert!(without_connections(&a, || ()).is_some());
        holder.join().unwrap();
        // The reading thread may open a connection inside its own read.
        assert!(without_connections(&a, || drop(Held::new(&a).unwrap())).is_some());
    }

    /// A store's main file is opened outside SQLite only in the files listed here (each for a
    /// reason that keeps it off files a connection may hold), and by admin only inside
    /// `read_outside_sqlite`.
    #[test]
    fn store_files_are_opened_outside_sqlite_only_where_listed() {
        const RAW: [&str; 10] = [
            "rustix::fs::open(",
            "File::open(",
            "OpenOptions::new()",
            "fs::read(",
            "File::create(",
            "fs::read_to_string(",
            "fs::write(",
            "openat(",
            "open_entry(",
            "fs::open(",
        ];
        // nbm-store: the file, and why its raw opens never touch a store a connection holds.
        let listed = [
            ("config.rs", "the configuration file"),
            ("witness.rs", "witness files"),
            (
                "hot_journal.rs",
                "the -journal placeholder; the header read, only through without_connections",
            ),
            (
                "to_wal.rs",
                "the put-back copy, only through without_connections",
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
                // A store built in a private work directory, before its connection-free rename.
                if name.ends_with("/new_store.rs") || name.ends_with("/shared_dir.rs") {
                    continue;
                }
                let text = production(&std::fs::read_to_string(&path).unwrap());
                let lines: Vec<&str> = text.lines().collect();
                for (i, line) in lines.iter().enumerate() {
                    if !RAW.iter().any(|r| line.contains(r)) {
                        continue;
                    }
                    let near = lines
                        .get(i.saturating_sub(12)..lines.len().min(i + 4))
                        .unwrap()
                        .join(" ");
                    let store = [
                        ".store(",
                        "wal_of(",
                        "sidecar(",
                        "\"-wal\"",
                        "\"-shm\"",
                        ".sqlite\"",
                        "store_name",
                        // A handle on the store directory (`data/realms/`).
                        "stores",
                    ];
                    let gated = lines
                        .get(i.saturating_sub(12)..i)
                        .unwrap()
                        .iter()
                        .any(|l| l.contains("read_outside_sqlite("));
                    if store.iter().any(|s| near.contains(s)) && !gated {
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

//! What this process last verified of each realm journal, so that opening or summarising a
//! file that has not changed since costs the same whatever its length.
//!
//! An entry is only used while the file is exactly as it was when the entry was recorded:
//! same device, inode, length, change time and modification time. Even then the last line
//! is read again and must still carry the recorded head. Anything else (a rename over
//! the path, a truncation, a write by anyone) means a full pass from the first line, as before.
//! Only `admin`'s own verified scans and its own appends record entries. Nothing is
//! written to disk: a restart starts with full passes.
use crate::chain::{ChainState, Kind};
use crate::line::{parse_line, Event, JournalLine};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

/// The file's identity and every attribute a write changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
}

impl Fingerprint {
    fn of(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.size(),
            ctime: (m.ctime(), m.ctime_nsec()),
            mtime: (m.mtime(), m.mtime_nsec()),
        }
    }
}

/// A verified file: its chain state after the last complete line and what summaries need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    pub state: ChainState,
    pub last_at: Option<i64>,
    pub last_refused_at: Option<i64>,
    /// Where the last complete line starts, and its length with the `\n`.
    pub last_line: Option<(u64, u64)>,
}

impl Verified {
    pub(crate) fn new(kind: Kind) -> Self {
        Self {
            state: ChainState::new(kind),
            last_at: None,
            last_refused_at: None,
            last_line: None,
        }
    }

    /// Takes in one more verified line that starts at `offset` and is `len` bytes with
    /// its `\n`.
    pub(crate) fn saw(&mut self, line: &JournalLine, offset: u64, len: u64) {
        self.last_at = Some(line.at);
        if line.event == Event::JournalRefused {
            self.last_refused_at = Some(line.at);
        }
        self.last_line = Some((offset, len));
    }

    /// Where the next line starts.
    pub(crate) fn end(&self) -> u64 {
        self.last_line.map_or(0, |(o, l)| o.saturating_add(l))
    }
}

struct Entry {
    print: Fingerprint,
    verified: Verified,
}

fn table() -> &'static Mutex<HashMap<PathBuf, Entry>> {
    static SEEN: OnceLock<Mutex<HashMap<PathBuf, Entry>>> = OnceLock::new();
    SEEN.get_or_init(Mutex::default)
}

fn with<T>(f: impl FnOnce(&mut HashMap<PathBuf, Entry>) -> T) -> T {
    // Entries are replaced whole, so a poisoned map is still consistent.
    f(&mut table().lock().unwrap_or_else(PoisonError::into_inner))
}

/// The recorded verification of `file` at `path`, if the file is unchanged since and its
/// last line still carries the recorded head. Realm journals only.
pub(crate) fn lookup(path: &Path, file: &File, kind: Kind) -> Option<Verified> {
    if kind != Kind::Realm {
        return None;
    }
    let print = Fingerprint::of(&file.metadata().ok()?);
    let found = with(|t| {
        t.get(path)
            .filter(|e| e.print == print && e.verified.state.kind == kind)
            .map(|e| e.verified.clone())
    })?;
    if found.end() != print.len {
        return None;
    }
    last_line_holds(file, &found).then_some(found)
}

fn last_line_holds(file: &File, v: &Verified) -> bool {
    let Some((offset, len)) = v.last_line else {
        return v.state.head.seq == 0;
    };
    let Ok(n) = usize::try_from(len) else {
        return false;
    };
    let mut buf = vec![0_u8; n];
    if file.read_exact_at(&mut buf, offset).is_err() {
        return false;
    }
    let Some((b'\n', body)) = buf.split_last() else {
        return false;
    };
    matches!(parse_line(body), Ok((line, hash)) if hash == v.state.head.hash
        && line.head() == v.state.head)
}

/// Records `verified` as what `file` at `path` holds now. Realm journals only.
pub(crate) fn record(path: &Path, file: &File, verified: &Verified) {
    if verified.state.kind != Kind::Realm {
        return;
    }
    let Ok(m) = file.metadata() else {
        forget(path);
        return;
    };
    let entry = Entry {
        print: Fingerprint::of(&m),
        verified: verified.clone(),
    };
    with(|t| t.insert(path.to_path_buf(), entry));
}

/// Drops what is recorded for `path`: the next open reads the whole file.
pub(crate) fn forget(path: &Path) {
    with(|t| t.remove(path));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use crate::file::JournalFile;
    use crate::line::{Event, JournalLine, Origin};
    use nbm_types::RealmId;
    use serde_json::json;
    use std::cell::Cell;
    use std::io::{Seek, SeekFrom, Write};

    thread_local! {
        /// Lines `scan` has read on this thread.
        pub(crate) static LINES_READ: Cell<u64> = const { Cell::new(0) };
    }

    fn read() -> u64 {
        LINES_READ.with(Cell::get)
    }

    /// A realm journal of `realm.created` plus `n` `keys.rotated` lines.
    fn journal(n: usize) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rlm.jsonl");
        let rid = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let mut jf = JournalFile::create(&path).unwrap();
        let actor = json!({"kind": "system"});
        let mut head = jf.head();
        let mut lines = Vec::new();
        let created = json!({"slug": "shop", "auth_host": "auth.example.com"});
        let first = JournalLine::seal(
            head,
            1,
            Origin::Admin,
            &rid,
            Event::RealmCreated,
            created,
            actor.clone(),
            json!({}),
        )
        .unwrap();
        head = first.head();
        lines.push(first);
        for _ in 0..n {
            let subject = json!({"active_kid": "k".repeat(43)});
            let l = JournalLine::seal(
                head,
                2,
                Origin::Admin,
                &rid,
                Event::KeysRotated,
                subject,
                actor.clone(),
                json!({}),
            )
            .unwrap();
            head = l.head();
            lines.push(l);
        }
        jf.append(&lines).unwrap();
        (dir, path)
    }

    #[test]
    fn reopening_an_unchanged_journal_reads_no_history() {
        let (_d, path) = journal(200);
        let before = read();
        let jf = JournalFile::open(&path).unwrap();
        assert_eq!(jf.head().seq, 201);
        drop(jf);
        let s = JournalFile::summarise(&path).unwrap();
        assert_eq!((s.head.seq, s.last_at, s.torn), (201, Some(2), false));
        let (_, verdict) = JournalFile::summarise_against(&path, Some(s.head)).unwrap();
        assert_eq!(verdict.unwrap().unwrap(), s.head);
        assert_eq!(read() - before, 0, "no line was read again");
    }

    #[test]
    fn appends_keep_the_record_current() {
        let (_d, path) = journal(3);
        let mut jf = JournalFile::open(&path).unwrap();
        let rid = *jf.realm_id().unwrap();
        let l = JournalLine::seal(
            jf.head(),
            9,
            Origin::Admin,
            &rid,
            Event::JournalRefused,
            json!({"count": 1, "reasons": {"bad_json": 1}}),
            json!({"kind": "system"}),
            json!({}),
        )
        .unwrap();
        jf.append(&[l]).unwrap();
        drop(jf);
        let before = read();
        let s = JournalFile::summarise(&path).unwrap();
        assert_eq!((s.head.seq, s.last_refused_at), (5, Some(9)));
        assert_eq!(read() - before, 0);
    }

    #[test]
    fn a_journal_changed_in_place_is_read_in_full_again() {
        let (_d, path) = journal(20);
        drop(JournalFile::open(&path).unwrap());
        // Same length, one byte different, inside an early line.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.iter().position(|b| *b == b'k').unwrap();
        bytes[at] = b'j';
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(&bytes).unwrap();
        drop(f);
        assert!(JournalFile::open(&path).is_err());
        assert!(JournalFile::summarise(&path).is_err());
    }

    #[test]
    fn a_changed_last_line_is_caught_even_with_the_same_attributes() {
        let (_d, path) = journal(5);
        drop(JournalFile::open(&path).unwrap());
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.iter().rposition(|b| *b == b'k').unwrap();
        bytes[at] = b'j';
        std::fs::write(&path, &bytes).unwrap();
        assert!(JournalFile::open(&path).is_err());
    }

    #[test]
    fn a_truncated_journal_is_read_in_full_again() {
        let (_d, path) = journal(5);
        drop(JournalFile::open(&path).unwrap());
        let len = std::fs::metadata(&path).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len - 3)
            .unwrap();
        let jf = JournalFile::open(&path).unwrap();
        assert!(jf.torn_tail().is_some());
        assert_eq!(jf.head().seq, 5);
    }
}

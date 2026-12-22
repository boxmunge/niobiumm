#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The realm journal's history across superseded files.
mod common;

use common::{rid, NOW, RID};
use nbm_journal::file::MAX_LINE_BYTES;
use nbm_journal::history::superseded_name;
use nbm_journal::{Actor, Event, History, JournalError, JournalFile, JournalLine, Origin};
use nbm_store::Head;
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The oldest reachable file starts with `realm.created`.
fn reaches_creation(h: &History) -> bool {
    let text = std::fs::read_to_string(&h.files()[0]).unwrap();
    let first: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    first["event"] == "realm.created"
}

const OTHER_RID: &str = "rlm_01jf0000000000000000000099";

fn seal(prev: Head, event: Event, subject: Value) -> JournalLine {
    seal_in(&rid(), prev, event, subject)
}

fn seal_in(realm: &RealmId, prev: Head, event: Event, subject: Value) -> JournalLine {
    JournalLine::seal(
        prev,
        NOW,
        Origin::Admin,
        realm,
        event,
        subject,
        Actor::System.to_value(),
        json!({}),
    )
    .unwrap()
}

fn applied(prev: Head) -> JournalLine {
    let rev = prev.seq;
    seal(
        prev,
        Event::RealmApplied,
        json!({"revision": rev, "config": {"roles": []}}),
    )
}

fn created() -> JournalLine {
    let zero = Head {
        seq: 0,
        hash: nbm_journal::ZERO_HASH,
    };
    seal(
        zero,
        Event::RealmCreated,
        json!({"slug": "shop", "auth_host": "auth.example.com"}),
    )
}

/// A `journal.started` linking to `name`, whose last line is `last`.
fn started(name: &str, last: &JournalLine) -> JournalLine {
    seal(
        last.head(),
        Event::JournalStarted,
        json!({
            "superseded_file": name,
            "superseded_last_seq": last.seq,
            "superseded_last_hash": last.hash.as_str(),
        }),
    )
}

/// Writes `first` and `more` filler lines to a new file; returns the last line.
fn build(path: &Path, first: JournalLine, more: usize) -> JournalLine {
    let mut lines = vec![first];
    for _ in 0..more {
        let prev = lines.last().unwrap().head();
        lines.push(applied(prev));
    }
    let mut jf = JournalFile::create(path).unwrap();
    jf.append(&lines).unwrap();
    lines.pop().unwrap()
}

struct Chain {
    _dir: tempfile::TempDir,
    dir: PathBuf,
    a: PathBuf,
    b: PathBuf,
    c: PathBuf,
}

fn name(stamp: &str) -> String {
    superseded_name(&rid(), stamp)
}

/// A (seq 1-5) <- B (6-8) <- C (9-11, current).
fn chain() -> Chain {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let (na, nb) = (name("20251219T104000Z"), name("20251220T104000Z"));
    let (a, b, c) = (
        dir.join(&na),
        dir.join(&nb),
        dir.join(format!("{RID}.jsonl")),
    );
    let a_last = build(&a, created(), 4);
    let b_last = build(&b, started(&na, &a_last), 2);
    build(&c, started(&nb, &b_last), 2);
    Chain {
        _dir: tmp,
        dir,
        a,
        b,
        c,
    }
}

fn seqs(h: &History) -> Vec<(usize, u64)> {
    let mut out = Vec::new();
    h.for_each(|i, line| {
        out.push((i, line.seq));
        Ok(())
    })
    .unwrap();
    out
}

fn open_err(dir: &Path) -> JournalError {
    History::open(dir, &rid()).unwrap_err()
}

#[test]
fn single_file_history() {
    let tmp = tempfile::tempdir().unwrap();
    let current = tmp.path().join(format!("{RID}.jsonl"));
    let last = build(&current, created(), 4);
    let h = History::open(tmp.path(), &rid()).unwrap().unwrap();
    assert_eq!(h.files(), &[current]);
    assert_eq!(h.head(), last.head());
    assert!(reaches_creation(&h));
    let want: Vec<(usize, u64)> = (1..=5).map(|s| (0, s)).collect();
    assert_eq!(seqs(&h), want);
    // The callback's own error stops the walk and comes back unchanged.
    let mut seen = 0;
    let err = h
        .for_each(|_, _| {
            seen += 1;
            Err(NbmError::new(ErrorCode::Conflict, None, "stop", "fix"))
        })
        .unwrap_err();
    assert_eq!(
        (err.code, err.message.as_str(), seen),
        (ErrorCode::Conflict, "stop", 1)
    );
}

#[test]
fn follows_superseded_links_oldest_first() {
    let c = chain();
    let h = History::open(&c.dir, &rid()).unwrap().unwrap();
    assert_eq!(h.files(), &[c.a.clone(), c.b.clone(), c.c.clone()]);
    assert_eq!(h.head().seq, 11);
    assert!(reaches_creation(&h));
    let got = seqs(&h);
    let want: Vec<(usize, u64)> = (1..=11)
        .map(|s| {
            (
                if s <= 5 {
                    0
                } else if s <= 8 {
                    1
                } else {
                    2
                },
                s,
            )
        })
        .collect();
    assert_eq!(got, want);
}

#[test]
fn link_head_mismatch_is_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let (na, nb) = (name("20251219T104000Z"), name("20251220T104000Z"));
    let a_last = build(&dir.join(&na), created(), 4);
    // B claims A ends at seq 5 with another hash.
    let mut forged = a_last.clone();
    forged.hash = applied(a_last.head()).hash;
    assert_ne!(forged.hash, a_last.hash);
    let b = dir.join(&nb);
    let b_last = build(&b, started(&na, &forged), 2);
    build(&dir.join(format!("{RID}.jsonl")), started(&nb, &b_last), 2);
    match open_err(dir) {
        JournalError::Corrupt { path, line, .. } => assert_eq!((path, line), (b, 1)),
        other => panic!("expected Corrupt, got {other:?}"),
    }
}

#[test]
fn dangling_link_stops_and_says_so() {
    let c = chain();
    std::fs::remove_file(&c.a).unwrap();
    let h = History::open(&c.dir, &rid()).unwrap().unwrap();
    assert_eq!(h.files(), &[c.b.clone(), c.c.clone()]);
    assert!(!reaches_creation(&h));
    assert_eq!(seqs(&h).first(), Some(&(0, 6)));
}

#[test]
fn link_name_outside_pattern_refused() {
    let other_rid = nbm_types::RealmId::parse(OTHER_RID).unwrap();
    let names = [
        "../x".to_owned(),
        superseded_name(&other_rid, "20251219T104000Z"),
        format!("{RID}.jsonl"),
        // Stamp shapes that pass the subject check and reach the matcher itself.
        name("20251219T10400Z"),
        name("20251219t104000Z"),
        name("2025a219T104000Z"),
    ];
    for bad in names {
        let tmp = tempfile::tempdir().unwrap();
        let current = tmp.path().join(format!("{RID}.jsonl"));
        let link = started(&bad, &applied(created().head()));
        // Raw bytes: `JournalFile::append` refuses a name with `/`.
        let mut f = std::fs::File::create(&current).unwrap();
        f.write_all(&link.to_line_bytes()).unwrap();
        match open_err(tmp.path()) {
            JournalError::Corrupt { path, line, .. } => {
                assert_eq!((path, line), (current.clone(), 1), "{bad}");
            }
            other => panic!("{bad}: expected Corrupt, got {other:?}"),
        }
    }
}

#[test]
fn missing_current_is_none() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(History::open(tmp.path(), &rid()).unwrap().is_none());
}

#[test]
fn torn_current_refused() {
    let c = chain();
    let mut f = std::fs::OpenOptions::new().append(true).open(&c.c).unwrap();
    f.write_all(br#"{"jv":1,"seq":12"#).unwrap();
    assert!(matches!(open_err(&c.dir), JournalError::Torn { .. }));
}

fn assert_corrupt(err: &NbmError, path: &Path, line: u64) {
    assert_eq!(err.code, ErrorCode::RealmNotReady, "{err}");
    let want = format!("{} line {line} failed verification", path.display());
    assert!(err.message.contains(&want), "{err}");
}

#[test]
fn first_line_of_another_realm_is_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    let current = tmp.path().join(format!("{RID}.jsonl"));
    let other = RealmId::parse(OTHER_RID).unwrap();
    let zero = Head {
        seq: 0,
        hash: nbm_journal::ZERO_HASH,
    };
    let line = seal_in(
        &other,
        zero,
        Event::RealmCreated,
        json!({"slug": "shop", "auth_host": "auth.example.com"}),
    );
    std::fs::write(&current, line.to_line_bytes()).unwrap();
    match open_err(tmp.path()) {
        JournalError::Corrupt { path, line, .. } => assert_eq!((path, line), (current, 1)),
        other => panic!("expected Corrupt, got {other:?}"),
    }
}

#[test]
fn for_each_refuses_a_file_that_no_longer_continues_its_link() {
    let c = chain();
    let h = History::open(&c.dir, &rid()).unwrap().unwrap();
    // A is replaced by another valid file with a different head after `open`.
    std::fs::remove_file(&c.a).unwrap();
    let zero = Head {
        seq: 0,
        hash: nbm_journal::ZERO_HASH,
    };
    let other_created = seal(
        zero,
        Event::RealmCreated,
        json!({"slug": "other", "auth_host": "auth.example.com"}),
    );
    build(&c.a, other_created, 4);
    let err = h.for_each(|_, _| Ok(())).unwrap_err();
    assert_corrupt(&err, &c.b, 1);
}

#[test]
fn for_each_refuses_an_emptied_linked_file() {
    let c = chain();
    let h = History::open(&c.dir, &rid()).unwrap().unwrap();
    std::fs::write(&c.b, b"").unwrap();
    let err = h.for_each(|_, _| Ok(())).unwrap_err();
    assert_corrupt(&err, &c.b, 1);
}

#[test]
fn for_each_refuses_a_current_file_that_moved_since_open() {
    let c = chain();
    let h = History::open(&c.dir, &rid()).unwrap().unwrap();
    let mut jf = JournalFile::open(&c.c).unwrap();
    jf.append(&[applied(jf.head())]).unwrap();
    drop(jf);
    let err = h.for_each(|_, _| Ok(())).unwrap_err();
    assert_corrupt(&err, &c.c, 4);
}

#[test]
fn over_long_line_is_damage_at_its_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let current = tmp.path().join(format!("{RID}.jsonl"));
    let huge = vec![b'x'; usize::try_from(MAX_LINE_BYTES).unwrap() + 1];
    for newline in [true, false] {
        let mut bytes = created().to_line_bytes();
        bytes.extend_from_slice(&huge);
        if newline {
            bytes.push(b'\n');
        }
        std::fs::write(&current, &bytes).unwrap();
        match open_err(tmp.path()) {
            JournalError::Corrupt { path, line, reason } => {
                assert_eq!((&path, line), (&current, 2), "{reason}");
                assert!(reason.contains("longer than"), "{reason}");
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }
}

#[test]
fn for_each_refuses_a_single_current_file_emptied_since_open() {
    let tmp = tempfile::tempdir().unwrap();
    let current = tmp.path().join(format!("{RID}.jsonl"));
    build(&current, created(), 2);
    let h = History::open(tmp.path(), &rid()).unwrap().unwrap();
    std::fs::write(&current, b"").unwrap();
    let err = h.for_each(|_, _| Ok(())).unwrap_err();
    assert_corrupt(&err, &current, 1);
}

#[test]
fn for_each_refuses_an_emptied_current_file() {
    let c = chain();
    let h = History::open(&c.dir, &rid()).unwrap().unwrap();
    std::fs::write(&c.c, b"").unwrap();
    let err = h.for_each(|_, _| Ok(())).unwrap_err();
    assert_corrupt(&err, &c.c, 1);
}

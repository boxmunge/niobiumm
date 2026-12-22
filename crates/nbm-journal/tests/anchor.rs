#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The re-anchor: `journal.started` swapped in, the old file set aside.
mod common;

use common::{rid, NOW, RID};
use nbm_journal::history::superseded_name;
use nbm_journal::{
    reanchor, Actor, Anchor, Event, History, JournalError, JournalFile, JournalLine, Origin,
    ZERO_HASH,
};
use nbm_store::Head;
use nbm_testkit::journal::{assert_file_valid, JournalKind};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

const STAMP: &str = "20251219T104000Z";

/// The fault observer is process-wide: every test that calls `reanchor` holds this.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn current(dir: &Path) -> PathBuf {
    dir.join(format!("{RID}.jsonl"))
}

/// A current file of `n` lines (`realm.created` then `realm.applied`); returns its head.
fn old_journal(dir: &Path, n: u64) -> Head {
    let zero = Head {
        seq: 0,
        hash: ZERO_HASH,
    };
    let seal = |prev, event, subject| {
        JournalLine::seal(
            prev,
            NOW,
            Origin::Admin,
            &rid(),
            event,
            subject,
            Actor::System.to_value(),
            json!({}),
        )
        .unwrap()
    };
    let mut lines = vec![seal(
        zero,
        Event::RealmCreated,
        json!({"slug": "shop", "auth_host": "auth.example.com"}),
    )];
    while u64::try_from(lines.len()).unwrap() < n {
        let prev = lines.last().unwrap().head();
        lines.push(seal(
            prev,
            Event::RealmApplied,
            json!({"revision": prev.seq, "config": {"roles": []}}),
        ));
    }
    let mut jf = JournalFile::create(&current(dir)).unwrap();
    jf.append(&lines).unwrap();
    jf.head()
}

fn plan(old: Option<Head>) -> Anchor {
    Anchor::plan(&rid(), old, STAMP, NOW + 60, Actor::System.to_value()).unwrap()
}

/// Every file in `dir`, by name, with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            (name, std::fs::read(e.path()).unwrap())
        })
        .collect()
}

#[cfg(feature = "test-hooks")]
fn copy_dir(from: &Path, to: &Path) {
    for (name, bytes) in snapshot(from) {
        std::fs::write(to.join(name), bytes).unwrap();
    }
}

#[test]
fn gap_reanchor_moves_old_aside_and_starts_linked() {
    let _g = serial();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let old = old_journal(dir, 3);
    let old_bytes = std::fs::read(current(dir)).unwrap();
    let a = plan(Some(old));
    let name = superseded_name(&rid(), STAMP);
    assert_eq!(a.superseded.as_deref(), Some(name.as_str()));
    let head = reanchor(dir, &rid(), &a).unwrap();
    assert_eq!(std::fs::read(dir.join(&name)).unwrap(), old_bytes);
    let new_bytes = std::fs::read(current(dir)).unwrap();
    assert_eq!(new_bytes, a.line.to_line_bytes());
    assert_eq!(a.line.event, Event::JournalStarted);
    assert_eq!((a.line.seq, a.line.prev_bytes()), (old.seq + 1, old.hash));
    assert_eq!(head, a.line.head());
    assert_eq!(
        a.line.subject,
        json!({
            "superseded_file": name,
            "superseded_last_seq": old.seq,
            "superseded_last_hash": a.line.prev.as_str(),
        })
    );
    let h = History::open(dir, &rid()).unwrap().unwrap();
    assert_eq!(h.files().len(), 2);
    assert_eq!(h.head(), head);
    assert_file_valid(&current(dir), JournalKind::Realm);
    // The temp file is gone.
    assert_eq!(snapshot(dir).len(), 2);
}

#[test]
fn missing_reanchor_starts_at_one() {
    let _g = serial();
    let tmp = tempfile::tempdir().unwrap();
    let a = plan(None);
    assert_eq!(a.superseded, None);
    let head = reanchor(tmp.path(), &rid(), &a).unwrap();
    assert_eq!((head.seq, a.line.prev_bytes()), (1, ZERO_HASH));
    assert_eq!(
        a.line.subject,
        json!({"superseded_file": null, "superseded_last_seq": null, "superseded_last_hash": null})
    );
    assert_eq!(
        std::fs::read(current(tmp.path())).unwrap(),
        a.line.to_line_bytes()
    );
    assert_eq!(snapshot(tmp.path()).len(), 1);
}

#[test]
fn anchor_round_trips_and_from_value_rechecks() {
    let a = plan(Some(Head {
        seq: 7,
        hash: [7; 32],
    }));
    let back = Anchor::from_value(&a.to_value()).unwrap();
    assert_eq!(back, a);
    let mut v = a.to_value();
    v["line"]["seq"] = json!(9);
    assert!(Anchor::from_value(&v).is_err());
    let mut v = a.to_value();
    v["superseded"] = Value::Null;
    assert!(Anchor::from_value(&v).is_err());
    assert!(Anchor::plan(&rid(), None, "../x", NOW, Actor::System.to_value()).is_ok());
    assert!(Anchor::plan(
        &rid(),
        Some(Head {
            seq: 1,
            hash: [1; 32]
        }),
        "../x",
        NOW,
        json!({})
    )
    .is_err());
}

#[cfg(feature = "test-hooks")]
#[test]
fn reanchor_is_idempotent_from_every_intermediate_state() {
    use std::sync::Arc;
    let _g = serial();
    for gap in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let a = plan(gap.then(|| old_journal(&dir, 4)));
        let copies: Arc<Mutex<Vec<(String, tempfile::TempDir)>>> = Arc::default();
        let (seen, src) = (Arc::clone(&copies), dir.clone());
        nbm_journal::fault::set_observer(Some(Box::new(move |point: &str| {
            let to = tempfile::tempdir().unwrap();
            copy_dir(&src, to.path());
            seen.lock().unwrap().push((point.to_owned(), to));
        })));
        let done = reanchor(&dir, &rid(), &a);
        nbm_journal::fault::set_observer(None);
        let head = done.unwrap();
        let finished = snapshot(&dir);
        let copies = std::mem::take(&mut *copies.lock().unwrap());
        let points: Vec<&str> = copies.iter().map(|(p, _)| p.as_str()).collect();
        let want: &[&str] = if gap {
            &[
                "finalise.anchor_tmp",
                "finalise.anchor_aside",
                "finalise.anchor_swapped",
            ]
        } else {
            &["finalise.anchor_tmp", "finalise.anchor_swapped"]
        };
        assert_eq!(points, want);
        for (point, copy) in &copies {
            assert_eq!(reanchor(copy.path(), &rid(), &a).unwrap(), head, "{point}");
            assert_eq!(snapshot(copy.path()), finished, "{point}");
        }
        assert_eq!(reanchor(&dir, &rid(), &a).unwrap(), head);
        assert_eq!(snapshot(&dir), finished);
    }
}

#[test]
fn reanchor_refuses_superseded_name_taken_by_other_bytes() {
    let _g = serial();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let old = old_journal(dir, 2);
    let before = std::fs::read(current(dir)).unwrap();
    let a = plan(Some(old));
    std::fs::write(dir.join(a.superseded.as_ref().unwrap()), b"other\n").unwrap();
    match reanchor(dir, &rid(), &a).unwrap_err() {
        JournalError::Io { source, .. } => {
            assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
        }
        other => panic!("expected InvalidData, got {other:?}"),
    }
    assert_eq!(std::fs::read(current(dir)).unwrap(), before);
}

#[test]
fn reanchor_refuses_an_old_file_that_moved_past_the_plan() {
    let _g = serial();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let old = old_journal(dir, 2);
    let a = plan(Some(Head {
        seq: old.seq + 1,
        hash: old.hash,
    }));
    let before = snapshot(dir);
    match reanchor(dir, &rid(), &a).unwrap_err() {
        JournalError::Io { source, .. } => {
            assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
        }
        other => panic!("expected InvalidData, got {other:?}"),
    }
    assert_eq!(snapshot(dir), before);
    // A plan with no old file refuses a realm that has one.
    assert!(reanchor(dir, &rid(), &plan(None)).is_err());
    assert_eq!(snapshot(dir), before);
}

#[test]
fn reanchor_replaces_a_symlink_at_the_temp_path_without_following_it() {
    let _g = serial();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let old = old_journal(dir, 2);
    let victim = tempfile::tempdir().unwrap();
    let target = victim.path().join("victim");
    std::fs::write(&target, b"keep\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.join(format!("{RID}.jsonl.anchor"))).unwrap();
    let a = plan(Some(old));
    reanchor(dir, &rid(), &a).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"keep\n");
    assert_eq!(std::fs::read(current(dir)).unwrap(), a.line.to_line_bytes());
    assert_eq!(snapshot(dir).len(), 2);
}

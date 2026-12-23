#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Admin's work in the directories it shares with `front`, on the real binary: a snapshot
//! taken by an earlier version (rollback-journal mode) is put back and finalised, which
//! converts it in a private directory and moves it into place, and a marker directory with
//! more entries than one poll lists still has every realm's marker looked up by name.
mod support;
use nbm_testkit::seed::to_delete_mode;
use serde_json::json;
use std::time::{Duration, Instant};
use support::browser::{up, SLUG};
use support::restore::{place_snapshot, snapshot, start_all, stop_all, store_path};

fn header_mode(path: &std::path::Path) -> [u8; 2] {
    let b = std::fs::read(path).unwrap();
    [b[18], b[19]]
}

#[test]
fn an_old_snapshot_put_back_is_converted_and_finalised() {
    let (mut h, id) = up();
    let snap = snapshot(&h, SLUG);
    to_delete_mode(&snap);
    assert_eq!(header_mode(&snap), [1, 1]);
    stop_all(&mut h);
    place_snapshot(&h, &id, &snap);
    start_all(&mut h);
    assert_eq!(
        h.admin("realm.status", json!({"realm": SLUG}))["state"],
        "awaiting_finalise"
    );
    h.admin("restore.finalise", json!({"realm": SLUG}));
    assert_eq!(header_mode(&store_path(&h, &id)), [2, 2]);
    assert_eq!(
        h.admin("realm.status", json!({"realm": SLUG}))["state"],
        "ready"
    );
    let left: Vec<String> = std::fs::read_dir(h.lib("data/realms"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".admin-work."))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_crowded_marker_directory_is_cleared_over_several_polls() {
    let (h, _id) = up();
    let dir = h.lib("data/outbox-pending");
    for i in 0..600 {
        std::fs::write(dir.join(format!("junk-{i:04}")), b"").unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::fs::read_dir(&dir).unwrap().count() > 0 {
        assert!(
            Instant::now() < deadline,
            "the marker directory was not cleared"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        h.admin("realm.status", json!({"realm": SLUG}))["state"],
        "ready"
    );
}

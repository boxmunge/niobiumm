#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Restore end to end on the real binary (contract §9.3): a snapshot is taken, a member is
//! disabled afterwards, the snapshot is placed back, and `restore.finalise` with the newer
//! journal head replays the disable, re-anchors nothing (the journal is complete), and brings
//! the realm back to `ready`. Every secret the run saw is noted for the log scan.
mod support;
use nbm_testkit::journal::{assert_file_valid, JournalKind};
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::{assert_schema, Harness, SchemaKind};
use serde_json::json;
use support::browser::{invite, up, Browser, SLUG};
use support::restore::{export_head, place_snapshot, start_all, stop_all};

fn front_get(h: &Harness, path: &str) -> nbm_testkit::http::Resp {
    Browser::new(h, "192.0.2.77").get_resp(path)
}

#[test]
fn restore_end_to_end() {
    let (mut h, id) = up();
    let mut auth = TestAuthenticator::new();
    let (status, v) = Browser::new(&h, "192.0.2.21").enrol(&invite(&h, SLUG), &mut auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let user = h.admin("member.list", json!({"realm": SLUG}))["members"][0]["user_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let snap = h.admin("export.snapshot", json!({"realm": SLUG}));
    let copy = h.lib(&format!("export/{}", snap["file"].as_str().unwrap()));
    export_head(&h, &id);
    h.admin("member.disable", json!({"realm": SLUG, "user_id": user}));
    // Export names carry the second they were taken; the second export waits for the next.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let head = export_head(&h, &id);

    stop_all(&mut h);
    place_snapshot(&h, &id, &copy);
    start_all(&mut h);

    let health = h.admin("health", json!({}));
    assert_eq!(health["realms"][0]["state"], "awaiting_finalise");
    let down = front_get(&h, "/r/acme/sign-in");
    assert_eq!(down.status, 503);
    assert!(down.text().contains("data-page=\"maintenance\""));

    let result = h.admin(
        "restore.finalise",
        json!({"realm": SLUG, "expected_journal_head": head}),
    );
    assert_schema("restore.finalise", SchemaKind::Result, &result);
    assert_eq!(result["users_disabled_by_replay"], 1, "{result}");

    assert_eq!(front_get(&h, "/r/acme/sign-in").status, 200);
    assert_file_valid(&h.lib(&format!("journal/{id}.jsonl")), JournalKind::Realm);
    assert_eq!(
        h.admin("realm.status", json!({"realm": SLUG}))["state"],
        "ready"
    );
    assert_eq!(h.scan_all().len(), 0, "{:?}", h.scan_all());
}

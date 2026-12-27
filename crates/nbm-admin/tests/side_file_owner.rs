#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A store's `-wal` or `-shm` owned by another user can only be read through SQLite, so admin
//! doesn't open the store: the realm is `starting` with `store_unsettled`, then
//! `store_unreadable` once that has lasted, and every report names the file, its owner and
//! the `chown` that fixes it. Alone in its binary: the owner is set through a process-wide
//! test hook (an atomic, read by admin's threads).
mod common;
use common::views::*;
use common::*;
use nbm_admin::wal_verdict::{quiet_failures, UNSETTLED_LIMIT};
use nbm_store::side_files::SIDE_FILE_OWNER;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

fn warning(h: &Value, code: &str) -> Option<String> {
    health_realm(h, "shop")["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == code)
        .map(|w| w["message"].as_str().unwrap().to_owned())
}

fn names_the_fix(text: &str) -> bool {
    text.contains(&format!("{SHOP}.sqlite-"))
        && text.contains("owned by uid")
        && text.contains("chown it to uid")
}

#[tokio::test]
async fn a_side_file_another_user_owns_reads_as_unsettled_then_unreadable_naming_the_chown() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    let me = std::fs::metadata(env.store_path(SHOP)).unwrap();
    let other = std::os::unix::fs::MetadataExt::uid(&me) + 1;
    SIDE_FILE_OWNER.store(other, Ordering::Relaxed);

    let s = status_of(&admin, "shop").await;
    assert_eq!(
        (s["state"].as_str(), s["starting_reason"].as_str()),
        (Some("starting"), Some("store_unsettled")),
        "{s}"
    );
    let h = ok("health", &admin.call("health", json!({})).await);
    let first = warning(&h, "store_unsettled").expect("store_unsettled");
    assert!(names_the_fix(&first), "{first}");
    assert!(warning(&h, "store_schema_tampered").is_none(), "{h}");
    let v = admin.call("invite.create", json!({"realm": "shop"})).await;
    let fix = v["error"]["fix"].as_str().unwrap_or_default();
    assert!(fix.contains("chown"), "{v}");

    // Only the owner's chown clears it: past the limit it is reported as unreadable.
    quiet_failures(&env.store_path(SHOP), UNSETTLED_LIMIT * 2);
    let h = ok("health", &admin.call("health", json!({})).await);
    let later = warning(&h, "store_unreadable").expect("store_unreadable");
    assert!(names_the_fix(&later), "{later}");
    assert!(warning(&h, "store_unsettled").is_none(), "{h}");
    let s = status_of(&admin, "shop").await;
    assert_eq!(s["state"], "starting", "{s}");

    SIDE_FILE_OWNER.store(0, Ordering::Relaxed);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
}

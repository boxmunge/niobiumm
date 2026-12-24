#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Whether a store's `-wal` is its own is read from the store's main file once per file and
//! witness generation in a process: routine ops on a ready realm don't read it again, a file
//! swapped in afterwards is read (and refused when it isn't the store the witness knows), and
//! a main file that can't be read steadily makes ops wait for a while, then counts as not the
//! store's.
mod common;
use common::views::*;
use common::*;
use nbm_admin::wal_verdict::{age_failures, main_file_reads, UNSETTLED_LIMIT};
use serde_json::json;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

/// A connection that keeps frames in the store's `-wal`, as a running `front` does.
fn front_with_frames(env: &Env, id: &str) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.execute_batch(
        "PRAGMA wal_autocheckpoint = 0; INSERT INTO rate_buckets VALUES (randomblob(32), 1, 1);",
    )
    .unwrap();
    assert!(
        std::fs::metadata(env.lib(&format!("data/realms/{id}.sqlite-wal")))
            .unwrap()
            .len()
            > 0
    );
    c
}

async fn call_ok(admin: &Admin, op: &str, args: serde_json::Value) {
    ok(op, &admin.call(op, args).await);
}

#[tokio::test]
async fn routine_ops_on_a_ready_realm_do_not_read_the_main_file_again() {
    let (env, _s) = two_realms().await;
    let _front = front_with_frames(&env, SHOP);
    let admin = env.start_admin(LONG).await;
    let path = env.store_path(SHOP);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    let checked = main_file_reads(&path);
    assert_eq!(checked, 1, "start-up reads the main file once");
    for _ in 0..3 {
        call_ok(&admin, "realm.status", json!({"realm": "shop"})).await;
        call_ok(&admin, "health", json!({})).await;
        call_ok(&admin, "realm.list", json!({})).await;
        call_ok(&admin, "invite.create", json!({"realm": "shop"})).await;
    }
    // Flushes every ready realm (one export per second: export names carry the second).
    call_ok(&admin, "journal.export", json!({})).await;
    assert_eq!(main_file_reads(&path), checked);
}

#[tokio::test]
async fn a_store_file_swapped_in_after_the_check_is_read_and_refused() {
    let (env, _s) = two_realms().await;
    let _front = front_with_frames(&env, SHOP);
    let admin = env.start_admin(LONG).await;
    let path = env.store_path(SHOP);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    let checked = main_file_reads(&path);
    // Another store of the realm (another generation) is renamed over the live one, with
    // the live store's `-wal` left beside it.
    let other = env.lib("other.sqlite");
    nbm_store::create_store(&other, &rid(SHOP), [0x5a; 32]).unwrap();
    std::fs::rename(&other, &path).unwrap();
    assert_eq!(
        status_of(&admin, "shop").await["state"],
        "awaiting_finalise"
    );
    assert!(main_file_reads(&path) > checked);
    let v = admin.call("invite.create", json!({"realm": "shop"})).await;
    assert_eq!(v["error"]["code"], "realm_not_ready", "{v}");
    // No path reads the put-back file through the old -wal: a copy is refused, and both
    // files stay as they are.
    let wal = env.lib(&format!("data/realms/{SHOP}.sqlite-wal"));
    let (main_bytes, wal_bytes) = (std::fs::read(&path).unwrap(), std::fs::read(&wal).unwrap());
    let v = admin
        .call("export.snapshot", json!({"realm": "shop"}))
        .await;
    assert_eq!(v["error"]["code"], "conflict", "{v}");
    assert_eq!(std::fs::read(&path).unwrap(), main_bytes);
    assert_eq!(std::fs::read(&wal).unwrap(), wal_bytes);
}

#[tokio::test]
async fn a_main_file_that_cannot_be_read_steadily_makes_ops_retry() {
    let (env, _s) = two_realms().await;
    let _front = front_with_frames(&env, SHOP);
    // Every page after the first unreadable, as a read torn by a checkpoint would see them.
    let path = env.store_path(SHOP);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.iter_mut().skip(4096).for_each(|b| *b = 0xA5);
    std::fs::write(&path, bytes).unwrap();
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "starting");
    let v = admin.call("invite.create", json!({"realm": "shop"})).await;
    assert_eq!(v["error"]["code"], "admin_starting", "{v}");
    assert_eq!(status_of(&admin, "blog").await["state"], "ready");
    let h = ok("health", &admin.call("health", json!({})).await);
    let codes = |slug: &str| -> Vec<serde_json::Value> {
        health_realm(&h, slug)["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|w| w["code"] == "store_unsettled")
            .cloned()
            .collect()
    };
    let shop = codes("shop");
    assert_eq!(shop.len(), 1, "{h}");
    let message = shop[0]["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("{SHOP}.sqlite")) && message.contains("500 ms"),
        "{message}"
    );
    assert_eq!(health_realm(&h, "shop")["state"], "starting");
    assert!(codes("blog").is_empty(), "{h}");
    assert_eq!(health_realm(&h, "blog")["state"], "ready");
    assert!(h["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|w| w["code"] != "admin_starting"));
}

#[tokio::test]
async fn a_main_file_that_stays_unreadable_is_reported_as_tampered() {
    let (env, _s) = two_realms().await;
    let _front = front_with_frames(&env, SHOP);
    let path = env.store_path(SHOP);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.iter_mut().skip(4096).for_each(|b| *b = 0xA5);
    std::fs::write(&path, bytes).unwrap();
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "starting");
    // Checks inside the retry period are answered from memory.
    let read = main_file_reads(&path);
    assert_eq!(status_of(&admin, "shop").await["state"], "starting");
    assert_eq!(main_file_reads(&path), read);
    age_failures(&path, UNSETTLED_LIMIT);
    assert_eq!(
        status_of(&admin, "shop").await["state"],
        "awaiting_finalise"
    );
    let h = ok("health", &admin.call("health", json!({})).await);
    assert!(
        health_realm(&h, "shop")["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "store_schema_tampered"),
        "{h}"
    );
    assert_eq!(status_of(&admin, "blog").await["state"], "ready");
}

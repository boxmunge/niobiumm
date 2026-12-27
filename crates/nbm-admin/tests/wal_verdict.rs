#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Whether a store's `-wal` is its own is read from the store's main file once per file and
//! witness generation in a process: routine ops on a ready realm don't read it again, a file
//! swapped in afterwards is read (and refused when it isn't the store the witness knows), and
//! a store that can't be read for now makes ops wait, is reported as unreadable once that
//! lasts, and is never taken for another store.
mod common;
use common::views::*;
use common::*;
use nbm_admin::wal_verdict::{
    age_failures, main_file_reads, quiet_failures, UNSETTLED_LIMIT, WAL_CEILING,
};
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

fn warning_codes(h: &serde_json::Value, slug: &str) -> Vec<String> {
    health_realm(h, slug)["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["code"].as_str().unwrap().to_owned())
        .collect()
}

/// A main file that stays unreadable is reported as `store_unreadable` while the realm stays
/// `starting`, never as another store's, and the realm comes back once a read succeeds.
#[tokio::test]
async fn a_main_file_that_stays_unreadable_is_reported_as_unreadable() {
    let (env, _s) = two_realms().await;
    let _front = front_with_frames(&env, SHOP);
    let path = env.store_path(SHOP);
    let good = std::fs::read(&path).unwrap();
    let mut bytes = good.clone();
    bytes.iter_mut().skip(4096).for_each(|b| *b = 0xA5);
    std::fs::write(&path, bytes).unwrap();
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "starting");
    // Checks inside the retry period are answered from memory.
    let read = main_file_reads(&path);
    assert_eq!(status_of(&admin, "shop").await["state"], "starting");
    assert_eq!(main_file_reads(&path), read);
    age_failures(&path, UNSETTLED_LIMIT);
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["state"], "starting", "{h}");
    let codes = warning_codes(&h, "shop");
    assert!(codes.contains(&"store_unreadable".to_owned()), "{h}");
    assert!(!codes.contains(&"store_unsettled".to_owned()), "{h}");
    assert!(!codes.contains(&"store_schema_tampered".to_owned()), "{h}");
    assert_eq!(status_of(&admin, "blog").await["state"], "ready");

    std::fs::write(&path, good).unwrap();
    age_failures(&path, UNSETTLED_LIMIT);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    let h = ok("health", &admin.call("health", json!({})).await);
    let codes = warning_codes(&h, "shop");
    assert!(codes.iter().all(|c| !c.starts_with("store_")), "{h}");
}

/// A store another connection keeps locked can't be read for now: the realm is `starting`
/// with `store_unsettled`, not awaiting finalise, and is ready once the lock goes.
#[tokio::test]
async fn a_store_locked_by_another_connection_reads_as_starting() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    let lock = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    lock.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .unwrap();
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["state"], "starting", "{h}");
    let codes = warning_codes(&h, "shop");
    assert!(codes.contains(&"store_unsettled".to_owned()), "{h}");
    assert!(!codes.contains(&"store_schema_tampered".to_owned()), "{h}");
    drop(lock);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
}

/// Failed reads of a store far apart, with no read finishing in between, are one run: a
/// reader that polls less often than the limit still sees `store_unreadable`.
#[tokio::test]
async fn failed_reads_far_apart_with_none_finishing_read_as_unreadable() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    let lock = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    lock.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .unwrap();
    assert_eq!(status_of(&admin, "shop").await["state"], "starting");
    // The last failure was long ago, and nothing read the store since.
    quiet_failures(&env.store_path(SHOP), UNSETTLED_LIMIT * 2);
    let h = ok("health", &admin.call("health", json!({})).await);
    let codes = warning_codes(&h, "shop");
    assert!(codes.contains(&"store_unreadable".to_owned()), "{h}");
    assert!(!codes.contains(&"store_unsettled".to_owned()), "{h}");
    drop(lock);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
    // A read that finished ends the run: the next failure starts a new one.
    let lock = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    lock.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;")
        .unwrap();
    let h = ok("health", &admin.call("health", json!({})).await);
    let codes = warning_codes(&h, "shop");
    assert!(codes.contains(&"store_unsettled".to_owned()), "{h}");
    drop(lock);
}

/// A `-wal` far larger than any store's own is not opened: the realm is `starting` with
/// `store_unsettled` naming its size, and is ready again once it is gone.
#[tokio::test]
async fn an_oversized_wal_is_not_opened() {
    let (env, _s) = two_realms().await;
    let front = front_with_frames(&env, SHOP);
    let wal = env.lib(&format!("data/realms/{SHOP}.sqlite-wal"));
    // Past the ceiling with holes, which take no disk space.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&wal)
        .unwrap()
        .set_len(WAL_CEILING + 4096)
        .unwrap();
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["state"], "starting", "{h}");
    let unsettled: Vec<_> = health_realm(&h, "shop")["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["code"] == "store_unsettled")
        .cloned()
        .collect();
    assert_eq!(unsettled.len(), 1, "{h}");
    assert!(
        unsettled[0]["message"]
            .as_str()
            .unwrap()
            .contains("-wal is"),
        "{h}"
    );
    assert_eq!(health_realm(&h, "blog")["state"], "ready", "{h}");
    // Once the frames are checkpointed and the -wal emptied, the realm is ready.
    front
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    assert_eq!(status_of(&admin, "shop").await["state"], "ready");
}

/// A checkpoint cut short after a migration leaves a main file that can't be read as a store
/// on its own, beside a `-wal` that holds the rest: admin finishes the checkpoint under its
/// own open and the realm is ready, at the new schema, with nothing lost.
#[tokio::test]
async fn a_checkpoint_cut_short_after_a_migration_is_finished_and_the_realm_is_ready() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let path = env.store_path(SHOP);
    nbm_testkit::seed::downgrade_to_v3(&path);
    // Closing this connection leaves the migration's frames in the -wal, as a crash does.
    let mut store = nbm_store::open_store(&path, &rid(SHOP), nbm_store::OpenMode::Admin).unwrap();
    nbm_store::migrate(&mut store).unwrap();
    drop(store);
    nbm_testkit::wal::cut_checkpoint_after(&path, 1);
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["state"], "ready", "{h}");
    assert_eq!(
        health_realm(&h, "shop")["store_schema"],
        nbm_store::STORE_SCHEMA,
        "{h}"
    );
    // The main file alone now carries the whole store.
    assert!(nbm_store::wal_guard::main_file_generation(&path, &rid(SHOP)).is_ok());
}

/// A checkpoint cut short whose frames carry another generation than the witness's: once the
/// checkpoint is finished, the main file is read again (whatever the `-wal` still holds), so
/// the store is refused and never opened, though its main file's `meta` page carried the
/// witness generation before.
#[tokio::test]
async fn frames_of_another_generation_are_refused_after_a_finished_cut_checkpoint() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let path = env.store_path(SHOP);
    nbm_testkit::seed::downgrade_to_v3(&path);
    // A reader from before the migration keeps every frame in the -wal, as a crash does.
    let reader = nbm_testkit::raw_store(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(rowid) FROM meta;")
        .unwrap();
    let mut store = nbm_store::open_store(&path, &rid(SHOP), nbm_store::OpenMode::Admin).unwrap();
    nbm_store::migrate(&mut store).unwrap();
    drop(store);
    drop(reader);
    nbm_testkit::raw_store(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0; UPDATE meta SET data_generation = randomblob(32);",
        )
        .unwrap();
    nbm_testkit::wal::cut_checkpoint_after(&path, 1);
    let admin = env.start_admin(LONG).await;
    let s = status_of(&admin, "shop").await;
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    assert!(s["users"].is_null(), "the store was opened: {s}");
}

/// A `-wal` with frames whose main file is gone: the store is missing (`awaiting_finalise`),
/// never `starting`, and nothing opens the name.
#[tokio::test]
async fn a_wal_left_without_its_main_file_reads_as_a_missing_store() {
    let (env, _s) = two_realms().await;
    nbm_testkit::raw_store(env.store_path(SHOP))
        .unwrap()
        .execute_batch("PRAGMA wal_autocheckpoint = 0; INSERT INTO rate_buckets VALUES (randomblob(32), 1, 1);")
        .unwrap();
    std::fs::remove_file(env.store_path(SHOP)).unwrap();
    assert!(
        env.lib(&format!("data/realms/{SHOP}.sqlite-wal"))
            .metadata()
            .unwrap()
            .len()
            > 0
    );
    let admin = env.start_admin(LONG).await;
    let s = status_of(&admin, "shop").await;
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    assert!(!env.store_path(SHOP).exists());
}

/// A store swapped for a symbolic link beside a `-wal` with frames fails its checks
/// (`awaiting_finalise`, `store_schema_tampered`), never `starting`.
#[tokio::test]
async fn a_store_swapped_for_a_link_beside_frames_fails_its_checks() {
    let (env, _s) = two_realms().await;
    nbm_testkit::raw_store(env.store_path(SHOP))
        .unwrap()
        .execute_batch("PRAGMA wal_autocheckpoint = 0; INSERT INTO rate_buckets VALUES (randomblob(32), 1, 1);")
        .unwrap();
    let path = env.store_path(SHOP);
    let aside = path.with_extension("orig");
    std::fs::rename(&path, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(
        health_realm(&h, "shop")["state"],
        "awaiting_finalise",
        "{h}"
    );
    assert!(
        warning_codes(&h, "shop").contains(&"store_schema_tampered".to_owned()),
        "{h}"
    );
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A failed start-up migration (contract §9.4): the realm is `store_not_migrated`, health
//! says why, ops are refused, the witness is untouched, and the next start retries.
mod common;
use common::apply::placed_back_v1_snapshot;
use common::views::*;
use common::*;
use nbm_testkit::seed::downgrade_to_v1;
use nbm_testkit::snapshot::StoreSnapshot;
use serde_json::json;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(600);

fn user_version(path: &std::path::Path) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap()
}

// One sequential test: the fault is a process-wide environment variable.
#[tokio::test]
async fn a_failed_migration_is_not_migrated_then_the_next_start_retries() {
    let (env, _signer) = two_realms().await;
    downgrade_to_v1(&env.store_path(SHOP));
    let gen_path = env.lib(&format!("witness/{SHOP}.gen"));
    let gen_before = std::fs::read(&gen_path).unwrap();

    std::env::set_var("NBM_TEST_FAIL_MIGRATION", "1");
    let (admin, rt) = env.start_killable_admin().await;
    std::env::remove_var("NBM_TEST_FAIL_MIGRATION");

    let r = status_of(&admin, "shop").await;
    assert_eq!(r["state"], "store_not_migrated", "{r}");
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["state"], "store_not_migrated");
    assert_eq!(shop["store_schema"], 1);
    let w = shop["warnings"].as_array().unwrap();
    let w = w.iter().find(|w| w["code"] == "migration_failed").unwrap();
    let msg = w["message"].as_str().unwrap();
    assert!(msg.contains(SHOP) && msg.contains("schema 2"), "{msg}");
    assert_eq!(health_realm(&h, "blog")["state"], "ready");

    let v = admin.call("member.list", json!({"realm": "shop"})).await;
    assert_eq!(v["error"]["code"], "realm_not_ready", "{v}");
    assert!(!v.to_string().contains("no such column"), "{v}");
    assert_eq!(std::fs::read(&gen_path).unwrap(), gen_before);
    assert_eq!(user_version(&env.store_path(SHOP)), 1, "store unchanged");
    drop(admin);
    rt.shutdown_background();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let admin = env.start_admin(LONG).await;
    let r = status_of(&admin, "shop").await;
    assert_eq!(r["state"], "ready", "{r}");
    assert_eq!(
        user_version(&env.store_path(SHOP)),
        i64::from(nbm_store::STORE_SCHEMA)
    );
    assert_eq!(std::fs::read(&gen_path).unwrap(), gen_before);

    // A restored v1 snapshot waits for finalise: start-up does not try (or fail) to migrate it.
    let (env, id) = placed_back_v1_snapshot().await;
    std::env::set_var("NBM_TEST_FAIL_MIGRATION", "1");
    let _signer = env.start_signer().await;
    let admin = env.start_admin(LONG).await;
    std::env::remove_var("NBM_TEST_FAIL_MIGRATION");
    let r = status_of(&admin, "shop").await;
    assert_eq!(r["state"], "awaiting_finalise", "{r}");
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["state"], "awaiting_finalise");
    let w = shop["warnings"].as_array().unwrap();
    assert!(w.iter().all(|w| w["code"] != "migration_failed"), "{w:?}");
    assert_eq!(user_version(&env.store_path(&id)), 1);

    // Finalise step 5 migrates it. A failed migration changes nothing and removes
    // the finalise intent; the realm still waits for finalise.
    let store = env.store_path(&id);
    let before = StoreSnapshot::take(&store);
    std::env::set_var("NBM_TEST_FAIL_MIGRATION", "1");
    let v = admin
        .call("restore.finalise", json!({"realm": "shop"}))
        .await;
    std::env::remove_var("NBM_TEST_FAIL_MIGRATION");
    assert_eq!(v["error"]["code"], "realm_not_ready", "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    let prefix = format!(
        "The restored store of shop could not be migrated to schema {}: ",
        nbm_store::STORE_SCHEMA
    );
    assert!(msg.starts_with(&prefix) && msg.ends_with('.'), "{msg}");
    assert_eq!(v["error"]["fix"], "The store is unchanged. Check admin's log, then retry restore.finalise, or restore a snapshot taken by this version.");
    assert_eq!(StoreSnapshot::take(&store), before);
    assert_eq!(user_version(&store), 1);
    let schema: i64 = rusqlite::Connection::open(&store)
        .unwrap()
        .query_row("SELECT store_schema FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(schema, 1);
    assert!(!env.lib(&format!("witness/{id}.intent")).exists());
    assert_eq!(
        status_of(&admin, "shop").await["state"],
        "awaiting_finalise"
    );
}

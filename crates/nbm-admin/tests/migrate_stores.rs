#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::apply::placed_back_v1_snapshot;
use common::*;
use nbm_testkit::seed::{downgrade_to_v1, downgrade_to_v2, downgrade_to_v3};
use nbm_testkit::snapshot::StoreSnapshot;
use serde_json::{json, Value};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(600);

#[allow(clippy::indexing_slicing)]
async fn start_up_migrates_before_anything_uses_it(downgrade: fn(&std::path::Path)) {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    downgrade(&env.store_path(SHOP));
    let admin = env.start_admin(LONG).await;
    let h = admin.call("health", json!({})).await;
    let r: Value = h["result"]["realms"][0].clone();
    let schema = nbm_store::STORE_SCHEMA;
    assert_eq!(r["state"], "ready", "{h}");
    assert_eq!(r["store_schema"], schema, "{h}");
    let raw = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    let v: i64 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(v, i64::from(schema));
}

#[tokio::test]
async fn start_up_migrates_a_v1_store_before_anything_uses_it() {
    start_up_migrates_before_anything_uses_it(downgrade_to_v1).await;
}

#[tokio::test]
async fn start_up_migrates_a_v2_store_before_anything_uses_it() {
    start_up_migrates_before_anything_uses_it(downgrade_to_v2).await;
}

#[tokio::test]
async fn start_up_migrates_a_v3_store_before_anything_uses_it() {
    start_up_migrates_before_anything_uses_it(downgrade_to_v3).await;
}

#[tokio::test]
async fn start_up_leaves_a_restored_v1_snapshot_untouched() {
    let (env, id) = placed_back_v1_snapshot().await;
    let path = env.store_path(&id);
    let before = StoreSnapshot::take(&path);
    let _signer = env.start_signer().await;
    let admin = env.start_admin(LONG).await;
    let h = admin.call("health", json!({})).await;
    let r: Value = h["result"]["realms"][0].clone();
    assert_eq!(r["state"], "awaiting_finalise", "{h}");
    assert_eq!(r["store_schema"], 1, "{h}");
    before.assert_unchanged_except(&StoreSnapshot::take(&path), &[]);
    let raw = rusqlite::Connection::open(&path).unwrap();
    let v: i64 = raw
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(v, 1);
}

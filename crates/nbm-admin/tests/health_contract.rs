//! `health.contract` reports the contract version this image implements (contract §6.16).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::*;
use nbm_testkit::assert_success_envelope;
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn health_reports_contract_2() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    let v = admin.call("health", json!({})).await;
    assert_success_envelope("health", &v);
    assert_eq!(v["result"]["contract"], json!(2));
}

/// The export-limit warning measures what the store holds (page count times page size), not
/// its main file's length: a main file made long by a hole raises nothing.
#[tokio::test]
async fn a_main_file_lengthened_by_a_hole_is_not_near_the_export_limit() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let store = env.lib(&format!("data/realms/{SHOP}.sqlite"));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(&store)
        .unwrap();
    f.set_len(3 << 30).unwrap();
    drop(f);
    let admin = env.start_admin(Duration::from_secs(30)).await;
    let v = admin.call("health", json!({})).await;
    assert_success_envelope("health", &v);
    let realm = &v["result"]["realms"][0];
    assert_eq!(realm["state"], "ready", "{realm}");
    assert!(
        !realm["warnings"]
            .to_string()
            .contains("store_near_export_limit"),
        "{realm}"
    );
}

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

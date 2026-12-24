#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Reports answer while admin reads one store outside SQLite for a long time (a put-back
//! store's copy into WAL mode): that realm reads as starting, the others as usual.
mod common;
use common::views::{codes, health_realm, ok, two_realms};
use common::{Admin, SHOP};
use serde_json::json;
use std::time::{Duration, Instant};

async fn timed(admin: &Admin, op: &str, args: serde_json::Value) -> serde_json::Value {
    let started = Instant::now();
    let v = admin.call(op, args).await;
    let took = started.elapsed();
    assert!(took < Duration::from_secs(8), "{op} took {took:?}");
    ok(op, &v)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_answer_within_8_seconds_during_a_long_read_of_one_store() {
    let (env, _signer) = two_realms().await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    common::run_dir::wait_started(&admin.ctx).await;
    let store = env.store_path(SHOP);
    let (tx, rx) = std::sync::mpsc::channel();
    let long = std::thread::spawn(move || {
        nbm_store::read_outside_sqlite(&store, || {
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(14));
        })
        .unwrap();
    });
    rx.recv().unwrap();
    // More reports at once than there are read slots: none waits behind another's store.
    let (h1, h2, h3, h4, list, shop, blog) = tokio::join!(
        timed(&admin, "health", json!({})),
        timed(&admin, "health", json!({})),
        timed(&admin, "health", json!({})),
        timed(&admin, "health", json!({})),
        timed(&admin, "realm.list", json!({})),
        timed(&admin, "realm.status", json!({"realm": "shop"})),
        timed(&admin, "realm.status", json!({"realm": "blog"})),
    );
    for h in [h1, h2, h3, h4] {
        let shop = health_realm(&h, "shop");
        assert_eq!(shop["state"], "starting", "{shop}");
        assert!(
            codes(&shop["warnings"]).contains(&"store_unsettled"),
            "{shop}"
        );
        assert_eq!(health_realm(&h, "blog")["state"], "ready", "{h}");
    }
    assert_eq!(shop["state"], "starting", "{shop}");
    assert_eq!(blog["state"], "ready", "{blog}");
    let states: Vec<_> = list["realms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["state"].clone())
        .collect();
    assert_eq!(states, [json!("ready"), json!("starting")], "{list}");
    long.join().unwrap();
}

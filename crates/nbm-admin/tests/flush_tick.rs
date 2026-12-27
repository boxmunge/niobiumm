#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The journal flusher (spec §4.3) and the maintenance tick (spec §2.6).
mod common;
use common::tick::*;
use common::*;
use nbm_admin::flusher::{poll_markers, MarkerLog};
use nbm_admin::tick::run_tick_once;
use nbm_admin::Ctx;
use nbm_proto::{SignerClient, SignerRequest};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const DAY: i64 = 86_400;
/// The shop's active key was activated at 1_766_000_100: 90 days later it is due.
const ROTATION_DUE: i64 = 1_766_000_100 + 90 * DAY;

/// A realm `shop` and a context on it (no admin socket, no background tasks).
async fn shop(clock: i64) -> (Env, SignerClient, Ctx, Moving) {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let clock = Moving::at(clock);
    let ctx = ctx_for(&env, clock.clone()).await;
    (env, signer, ctx, clock)
}

fn health_shop(h: &Value) -> Value {
    h["result"]["realms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["realm"] == "shop")
        .unwrap()
        .clone()
}

fn codes(w: &Value) -> Vec<String> {
    w.as_array()
        .unwrap()
        .iter()
        .map(|x| x["code"].as_str().unwrap().to_owned())
        .collect()
}

// ---- the flusher ----

#[tokio::test]
async fn staged_rows_flushed_within_3s_after_marker() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    stage_user_created(&env, SHOP);
    assert_eq!(pending(&env, SHOP), 1);
    touch(&env, SHOP);
    let start = Instant::now();
    while pending(&env, SHOP) != 0 {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "not flushed in 3 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(events(&env, SHOP).last().unwrap(), "user.created");
    assert!(!marker(&env, SHOP).exists(), "the marker is deleted");
    let h = admin.call("health", json!({})).await;
    assert_eq!(health_shop(&h)["journal_head_ok"], true);
}

#[tokio::test]
async fn startup_flushes_every_realm_before_serving() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    stage_user_created(&env, SHOP);
    let _admin = env.start_admin(Duration::from_secs(30)).await;
    assert_eq!(pending(&env, SHOP), 0);
    assert_eq!(events(&env, SHOP).last().unwrap(), "user.created");
}

#[tokio::test]
async fn marker_for_unknown_realm_ignored_and_logged() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    stage_user_created(&env, SHOP);
    touch(&env, STRANGER);
    touch(&env, "not-a-realm");
    touch(&env, SHOP);
    let mut log = MarkerLog::default();
    let report = poll_markers(&ctx, &mut log).await;
    let mut ignored = report.ignored.clone();
    ignored.sort();
    assert_eq!(ignored, vec!["not-a-realm".to_owned(), STRANGER.to_owned()]);
    assert_eq!(report.flushed, vec![rid(SHOP)]);
    for name in [STRANGER, "not-a-realm", SHOP] {
        assert!(!marker(&env, name).exists(), "{name} deleted");
    }
    assert_eq!(pending(&env, SHOP), 0);
}

#[tokio::test]
async fn a_known_realms_marker_is_taken_only_under_the_realm_lock() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    stage_user_created(&env, SHOP);
    touch(&env, SHOP);
    let held = ctx.locks.lock(&rid(SHOP)).await;
    let mut log = MarkerLog::default();
    let poll = poll_markers(&ctx, &mut log);
    tokio::pin!(poll);
    let waited = tokio::time::timeout(Duration::from_millis(300), &mut poll).await;
    assert!(waited.is_err(), "the poll waits for the realm lock");
    assert!(
        marker(&env, SHOP).exists(),
        "the marker stays while another holder has the realm"
    );
    drop(held);
    let report = poll.await;
    assert_eq!(report.flushed, vec![rid(SHOP)]);
    assert!(!marker(&env, SHOP).exists());
    assert_eq!(pending(&env, SHOP), 0);
}

#[tokio::test]
async fn refused_staged_event_counted_realm_stays_ready() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    stage_raw(&env, SHOP, b"{not json");
    stage_user_created(&env, SHOP);
    touch(&env, SHOP);
    poll_markers(&ctx, &mut MarkerLog::default()).await;
    let lines = journal(&env, SHOP);
    let events: Vec<_> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
    assert_eq!(
        &events[events.len() - 2..],
        ["user.created", "journal.refused"]
    );
    assert_eq!(lines.last().unwrap()["subject"]["count"], 1);
    assert_eq!(pending(&env, SHOP), 0);
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["state"], "ready");
    assert!(codes(&shop["warnings"]).contains(&"journal_refused".to_owned()));
}

// ---- keys ----

#[tokio::test]
async fn tick_rotates_after_90_days() {
    let (env, _s, ctx, clock) = shop(NOW).await;
    let before = config_keys(&env, SHOP);
    let (old_active, old_next) = (before[0].0.clone(), before[1].0.clone());
    let report = run_tick_once(&ctx).await;
    assert!(report.rotated.is_empty(), "{report:?}");
    clock.set(ROTATION_DUE - 1);
    assert!(run_tick_once(&ctx).await.rotated.is_empty());
    clock.set(ROTATION_DUE);
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.rotated, vec![rid(SHOP)], "{report:?}");
    let keys = config_keys(&env, SHOP);
    let state_of = |kid: &str| keys.iter().find(|k| k.0 == kid).unwrap().1.clone();
    assert_eq!(state_of(&old_next), "active", "next was promoted");
    assert_eq!(state_of(&old_active), "retiring");
    assert_eq!(keys.iter().filter(|k| k.1 == "next").count(), 1);
    assert_eq!(signer_kids(&ctx, SHOP).await.len(), 3);
    assert_eq!(events(&env, SHOP).last().unwrap(), "keys.rotated");
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["active_kid"], old_next);
    assert_eq!(shop["keys_consistent"], true);
    // Idempotent: a second run changes nothing.
    assert!(run_tick_once(&ctx).await.rotated.is_empty());
    assert_eq!(config_keys(&env, SHOP), keys);
}

#[tokio::test]
async fn tick_retires_after_24h_and_deletes_private_key() {
    let (env, _s, ctx, clock) = shop(NOW).await;
    let old_active = config_keys(&env, SHOP)[0].0.clone();
    let r = call(&ctx, "keys.rotate", json!({"realm": "shop"})).await;
    assert_eq!(r["ok"], true, "{r}");
    assert!(signer_kids(&ctx, SHOP).await.contains(&old_active));
    clock.set(NOW + DAY);
    let report = run_tick_once(&ctx).await;
    assert!(
        report.retired.is_empty(),
        "exactly 24 h is not more than 24 h: {report:?}"
    );
    clock.set(NOW + DAY + 1);
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.retired, vec![(rid(SHOP), vec![old_active.clone()])]);
    assert!(!signer_kids(&ctx, SHOP).await.contains(&old_active));
    let keys = config_keys(&env, SHOP);
    assert_eq!(keys.iter().filter(|k| k.1 == "active").count(), 1);
    assert_eq!(keys.iter().filter(|k| k.1 == "next").count(), 1);
}

#[tokio::test]
async fn retired_keys_leave_the_config_once_their_private_key_is_gone() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    let r = call(
        &ctx,
        "keys.rotate",
        json!({"realm": "shop", "retire_previous_now": true}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let keys = config_keys(&env, SHOP);
    assert_eq!(
        keys.iter().filter(|k| k.1 == "retired").count(),
        2,
        "{keys:?}"
    );
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.pruned, vec![rid(SHOP)], "{report:?}");
    let keys = config_keys(&env, SHOP);
    let states: Vec<_> = keys.iter().map(|k| k.1.as_str()).collect();
    assert_eq!(states, ["active", "next"], "the carry rule holds");
    assert_eq!(signer_kids(&ctx, SHOP).await.len(), 2);
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["state"], "ready");
    assert_eq!(shop["keys_consistent"], true);
    assert!(run_tick_once(&ctx).await.pruned.is_empty());
}

#[tokio::test]
async fn keys_inconsistent_reported_not_fixed() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    let kids = config_keys(&env, SHOP);
    let config = std::fs::read(env.lib(&format!("config/{SHOP}.json"))).unwrap();
    ctx.signer
        .call(SignerRequest::KeyDelete {
            realm_id: rid(SHOP),
            kids: vec![kids[1].0.clone()],
        })
        .await
        .unwrap();
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.keys_inconsistent, vec![rid(SHOP)]);
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["keys_consistent"], false);
    assert_eq!(shop["state"], "ready");
    assert_eq!(
        std::fs::read(env.lib(&format!("config/{SHOP}.json"))).unwrap(),
        config,
        "nothing is changed automatically"
    );
    assert_eq!(signer_kids(&ctx, SHOP).await.len(), 1);
}

// ---- checks ----

#[tokio::test]
async fn journal_head_ok_false_after_truncation() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    let path = env.journal_path(SHOP);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{}\n", text.lines().next().unwrap())).unwrap();
    stage_user_created(&env, SHOP);
    let report = run_tick_once(&ctx).await;
    assert_eq!(
        pending(&env, SHOP),
        1,
        "nothing is appended to a journal behind its witness"
    );
    assert_eq!(report.journal_head_bad, vec![rid(SHOP)], "{report:?}");
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["journal_head_ok"], false);
    assert_eq!(shop["state"], "ready");
}

#[tokio::test]
async fn store_tamper_puts_realm_awaiting_finalise_with_warning() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    let raw = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    raw.execute_batch("CREATE TRIGGER evil AFTER INSERT ON users BEGIN SELECT 1; END;")
        .unwrap();
    drop(raw);
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.refused, vec![rid(SHOP)], "{report:?}");
    assert!(!env.lib(&format!("witness/{SHOP}.gen")).exists());
    let refused = std::fs::read_dir(env.lib("witness"))
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".gen.refused-"));
    assert!(refused, "the witness generation is renamed (spec §4.3)");
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["state"], "awaiting_finalise");
    assert!(codes(&shop["warnings"]).contains(&"store_schema_tampered".to_owned()));
}

#[tokio::test]
async fn tick_reports_the_signable_admin_warning_and_unknown_stores() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    std::fs::write(env.lib(&format!("data/realms/{STRANGER}.sqlite")), b"x").unwrap();
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.unknown_stores, vec![format!("{STRANGER}.sqlite")]);
    let h = call(&ctx, "health", json!({})).await;
    assert!(codes(&health_shop(&h)["warnings"]).contains(&"no_signable_admin".to_owned()));
    assert!(codes(&h["result"]["warnings"]).contains(&"unknown_store".to_owned()));
}

#[tokio::test]
async fn tick_rebuilds_a_registry_that_differs_from_the_configuration() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    let report = run_tick_once(&ctx).await;
    assert!(report.registry_rebuilt, "no registry yet: {report:?}");
    let path = env.lib("config/registry.json");
    let good = std::fs::read(&path).unwrap();
    assert!(!run_tick_once(&ctx).await.registry_rebuilt);
    std::fs::write(&path, b"{\"slugs\":{},\"gate_hosts\":{}}").unwrap();
    assert!(run_tick_once(&ctx).await.registry_rebuilt);
    assert_eq!(std::fs::read(&path).unwrap(), good);
}

// ---- the journal must extend its witness head ----

#[tokio::test]
async fn journaled_ops_refuse_a_truncated_journal_and_write_nothing() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    let path = env.journal_path(SHOP);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{}\n", text.lines().next().unwrap())).unwrap();
    let files = |env: &Env| {
        (
            std::fs::read(env.journal_path(SHOP)).unwrap(),
            std::fs::read(env.lib(&format!("config/{SHOP}.json"))).unwrap(),
            std::fs::read(env.lib(&format!("witness/{SHOP}.head"))).unwrap(),
        )
    };
    let before = files(&env);
    for (op, args) in [
        ("keys.rotate", json!({"realm": "shop"})),
        (
            "realm.apply",
            common::apply::args("shop", 4, common::apply::shop_spec(), Some("shop")),
        ),
    ] {
        let r = call(&ctx, op, args).await;
        assert_eq!(r["ok"], false, "{op}: {r}");
        assert_eq!(r["error"]["code"], "realm_not_ready", "{op}: {r}");
    }
    assert_eq!(files(&env), before, "nothing was written");
    assert!(!env.lib(&format!("witness/{SHOP}.intent")).exists());
    let shop = health_shop(&call(&ctx, "health", json!({})).await);
    assert_eq!(shop["journal_head_ok"], false);
    assert_eq!(shop["state"], "ready");
}

// ---- purge of expired rows ----

#[tokio::test]
async fn tick_purges_expired_rows_in_each_ready_realm() {
    let (env, _s, ctx, _c) = shop(NOW).await;
    {
        let c = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
        c.execute(
            "INSERT INTO deny_jti VALUES ('old', ?1), ('live', ?2)",
            [NOW - 1, NOW + 100],
        )
        .unwrap();
    }
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.purged.len(), 1, "{report:?}");
    assert_eq!(report.purged[0].0, rid(SHOP));
    assert_eq!(report.purged[0].1.deny_jti, 1);
    let c = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    let left: Vec<String> = c
        .prepare("SELECT jti FROM deny_jti")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(left, ["live"]);
    assert!(run_tick_once(&ctx).await.purged.is_empty());
}

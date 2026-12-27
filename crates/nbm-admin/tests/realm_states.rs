#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::views::*;
use common::*;
use nbm_store::{write_registry, Registry, RegistryEntry, RegistryState};
use nbm_types::{Host, RealmSlug};
use serde_json::{json, Value};
use std::io::Write;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

// ---- §9.1 states ----

#[tokio::test]
async fn witness_generation_missing_or_mismatched_is_awaiting_finalise() {
    let (env, _s) = two_realms().await;
    std::fs::remove_file(env.lib(&format!("witness/{SHOP}.gen"))).unwrap();
    nbm_journal::write_gen(&env.lib("witness"), &rid(BLOG), [8; 32]).unwrap();
    let admin = env.start_admin(LONG).await;
    for slug in ["shop", "blog"] {
        let r = status_of(&admin, slug).await;
        assert_eq!(r["state"], "awaiting_finalise", "{slug}");
        // The store is still readable, so its counts are reported.
        assert_eq!(
            r["users"],
            json!({"active": 0, "disabled": 0, "invited": 0})
        );
    }
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["state"], "awaiting_finalise");
    let list = ok("realm.list", &admin.call("realm.list", json!({})).await);
    assert!(list["realms"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["state"] == "awaiting_finalise"));
}

#[tokio::test]
async fn store_behind_the_witness_head_is_awaiting_finalise() {
    let (env, _s) = two_realms().await;
    let mut store = nbm_store::open_store(
        &env.store_path(SHOP),
        &rid(SHOP),
        nbm_store::OpenMode::Admin,
    )
    .unwrap();
    store
        .write_tx(|tx| {
            nbm_store::meta::set_journal_head(
                tx,
                nbm_store::Head {
                    seq: 1,
                    hash: [1; 32],
                },
            )
        })
        .unwrap();
    drop(store);
    let admin = env.start_admin(LONG).await;
    assert_eq!(
        status_of(&admin, "shop").await["state"],
        "awaiting_finalise"
    );
    assert_eq!(status_of(&admin, "blog").await["state"], "ready");
}

/// A head the witness never recorded, ahead of it or at its seq with another hash, can't
/// tell the live store from an older copy, so the realm is not ready.
#[tokio::test]
async fn store_head_the_witness_never_recorded_is_awaiting_finalise() {
    let (env, _s) = two_realms().await;
    for (slug, ahead) in [(SHOP, 1000), (BLOG, 0)] {
        let w = nbm_journal::read_head(&env.lib("witness"), &rid(slug))
            .unwrap()
            .unwrap();
        let head = nbm_store::Head {
            seq: w.seq + ahead,
            hash: [1; 32],
        };
        let mut store = nbm_store::open_store(
            &env.store_path(slug),
            &rid(slug),
            nbm_store::OpenMode::Admin,
        )
        .unwrap();
        store
            .write_tx(|tx| nbm_store::meta::set_journal_head(tx, head))
            .unwrap();
    }
    let admin = env.start_admin(LONG).await;
    for slug in ["shop", "blog"] {
        assert_eq!(
            status_of(&admin, slug).await["state"],
            "awaiting_finalise",
            "{slug}"
        );
    }
}

#[tokio::test]
async fn a_missing_store_or_config_is_awaiting_finalise_with_nulls() {
    let (env, _s) = two_realms().await;
    std::fs::remove_file(env.store_path(SHOP)).unwrap();
    std::fs::remove_file(env.lib(&format!("config/{BLOG}.json"))).unwrap();
    let admin = env.start_admin(LONG).await;
    let shop = status_of(&admin, "shop").await;
    assert_eq!(shop["state"], "awaiting_finalise");
    assert_eq!(shop["users"], Value::Null);
    assert_eq!(
        shop["display_name"], "shop realm",
        "the configuration is still readable"
    );
    let blog = status_of(&admin, "blog").await;
    assert_eq!(blog["state"], "awaiting_finalise");
    assert_eq!(blog["display_name"], Value::Null);
    assert_eq!(
        blog["issuer"], "https://auth.example.com/r/blog",
        "never null, derived from the journal"
    );
    assert_eq!(blog["keys"], Value::Null);
}

#[tokio::test]
async fn a_tampered_store_is_awaiting_finalise_with_a_health_warning() {
    let (env, _s) = two_realms().await;
    let raw = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    raw.execute_batch("CREATE TRIGGER evil AFTER INSERT ON users BEGIN SELECT 1; END;")
        .unwrap();
    drop(raw);
    let admin = env.start_admin(LONG).await;
    assert_eq!(
        status_of(&admin, "shop").await["state"],
        "awaiting_finalise"
    );
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["store_schema"], Value::Null);
    assert!(codes(&shop["warnings"]).contains(&"store_schema_tampered"));
}

#[tokio::test]
async fn a_newer_store_schema_is_store_too_new() {
    let (env, _s) = two_realms().await;
    let raw = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    raw.pragma_update(None, "user_version", 99).unwrap();
    drop(raw);
    let admin = env.start_admin(LONG).await;
    let r = status_of(&admin, "shop").await;
    assert_eq!(r["state"], "store_too_new");
    assert_eq!(r["users"], Value::Null);
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["state"], "store_too_new");
}

/// A store one schema ahead of this binary (a rollback after an upgrade migrated it): admin
/// stays up and reports it, leaves its bytes alone, and the other realm stays ready.
#[tokio::test]
async fn a_store_one_schema_ahead_is_store_too_new_untouched_and_others_ready() {
    let (env, _s) = two_realms().await;
    let ahead = i64::from(nbm_store::STORE_SCHEMA) + 1;
    let raw = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    raw.pragma_update(None, "user_version", ahead).unwrap();
    raw.execute("UPDATE meta SET store_schema = ?1", [ahead])
        .unwrap();
    drop(raw);
    let before = std::fs::read(env.store_path(SHOP)).unwrap();
    let admin = env.start_admin(LONG).await;
    for _ in 0..2 {
        assert_eq!(status_of(&admin, "shop").await["state"], "store_too_new");
        assert_eq!(status_of(&admin, "blog").await["state"], "ready");
        let h = ok("health", &admin.call("health", json!({})).await);
        assert_eq!(health_realm(&h, "shop")["state"], "store_too_new");
        assert_eq!(health_realm(&h, "blog")["state"], "ready");
    }
    assert_eq!(std::fs::read(env.store_path(SHOP)).unwrap(), before);
}

#[tokio::test]
async fn a_newer_journal_line_is_journal_too_new() {
    let (env, _s) = two_realms().await;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(env.journal_path(SHOP))
        .unwrap();
    f.write_all(b"{\"jv\":2,\"future\":true}\n").unwrap();
    drop(f);
    let admin = env.start_admin(LONG).await;
    assert_eq!(status_of(&admin, "shop").await["state"], "journal_too_new");
    assert_eq!(status_of(&admin, "blog").await["state"], "ready");
    assert!(!admin.ctx.realms.all().1);
}

fn registry_state(env: &Env, slug: &str) -> Value {
    let reg: Value =
        serde_json::from_slice(&std::fs::read(env.lib("config/registry.json")).unwrap()).unwrap();
    reg["slugs"][slug]["state"].clone()
}

/// Front learns a realm's state from the registry only: a realm journal too new for this
/// binary is written there as `journal_too_new`, so front serves the realm as maintenance.
#[tokio::test]
async fn a_newer_journal_line_reaches_the_registry() {
    let (env, _s) = two_realms().await;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(env.journal_path(SHOP))
        .unwrap();
    f.write_all(b"{\"jv\":2,\"future\":true}\n").unwrap();
    drop(f);
    let admin = env.start_admin(LONG).await;
    assert_eq!(registry_state(&env, "shop"), "journal_too_new");
    assert_eq!(registry_state(&env, "blog"), "ready");
    // The tick's registry check keeps it.
    nbm_admin::tick::run_tick_once(&admin.ctx).await;
    assert_eq!(registry_state(&env, "shop"), "journal_too_new");
}

/// With the instance journal too new, every realm in the existing registry is marked
/// `journal_too_new`.
#[tokio::test]
async fn a_newer_instance_journal_marks_every_registry_entry() {
    let (env, _s) = two_realms().await;
    let mut slugs = Registry::default();
    for (id, slug) in [(SHOP, "shop"), (BLOG, "blog")] {
        slugs.slugs.insert(
            RealmSlug::parse(slug).unwrap(),
            RegistryEntry {
                realm_id: rid(id),
                auth_host: Host::parse("auth.example.com").unwrap(),
                state: RegistryState::Ready,
            },
        );
    }
    write_registry(&env.lib("config"), &slugs).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(env.lib("journal/instance.jsonl"))
        .unwrap();
    f.write_all(b"{\"jv\":2}\n").unwrap();
    drop(f);
    let _admin = env.start_admin(LONG).await;
    assert_eq!(registry_state(&env, "shop"), "journal_too_new");
    assert_eq!(registry_state(&env, "blog"), "journal_too_new");
}

#[tokio::test]
async fn a_newer_instance_journal_makes_every_realm_journal_too_new() {
    let (env, _s) = two_realms().await;
    let mut slugs = Registry::default();
    for (id, slug) in [(SHOP, "shop"), (BLOG, "blog")] {
        slugs.slugs.insert(
            RealmSlug::parse(slug).unwrap(),
            RegistryEntry {
                realm_id: rid(id),
                auth_host: Host::parse("auth.example.com").unwrap(),
                state: RegistryState::JournalTooNew,
            },
        );
    }
    write_registry(&env.lib("config"), &slugs).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(env.lib("journal/instance.jsonl"))
        .unwrap();
    f.write_all(b"{\"jv\":2}\n").unwrap();
    drop(f);
    let registry = std::fs::read_to_string(env.lib("config/registry.json")).unwrap();
    let admin = env.start_admin(LONG).await;
    // Start-up must not rewrite the registry from a realm set it could not read.
    assert_eq!(
        std::fs::read_to_string(env.lib("config/registry.json")).unwrap(),
        registry
    );
    for slug in ["shop", "blog"] {
        assert_eq!(
            status_of(&admin, slug).await["state"],
            "journal_too_new",
            "{slug}"
        );
    }
    let list = ok("realm.list", &admin.call("realm.list", json!({})).await);
    assert_eq!(list["realms"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn derive_state_matches_what_the_ops_report() {
    let (env, _s) = two_realms().await;
    std::fs::remove_file(env.lib(&format!("witness/{SHOP}.gen"))).unwrap();
    let admin = env.start_admin(LONG).await;
    let ctx = &admin.ctx;
    assert_eq!(
        nbm_admin::state::derive_state(ctx, &rid(SHOP)).await,
        nbm_admin::RealmState::AwaitingFinalise
    );
    assert_eq!(
        nbm_admin::state::derive_state(ctx, &rid(BLOG)).await,
        nbm_admin::RealmState::Ready
    );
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
    let warnings = health_realm(&h, "shop")["warnings"].to_string();
    assert!(warnings.contains("store_schema_tampered"), "{h}");
}

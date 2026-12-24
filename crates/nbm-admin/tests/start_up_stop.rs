//! Stopping admin after a start that served first, and what a start makes of the set-aside
//! file it finds.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod common;
use common::run_dir::*;
use common::*;
use nbm_testkit::{assert_error_envelope, assert_success_envelope};
use serde_json::json;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

fn bind_cfg(env: &Env) -> nbm_admin::AdminConfig {
    nbm_admin::AdminConfig::new(env.root.clone(), env.uid)
}

/// A stop that cuts the start-up work short keeps the note until the final flush (which opens
/// the stores too) is done, and the count of the earlier end stays after the stop.
#[tokio::test]
async fn a_stop_during_start_up_work_keeps_the_note_through_the_final_flush() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing flush {SHOP} 0\n"));
    let blog = hold(&env, &format!("migration-{BLOG}"));
    let flush = hold(&env, "final-flush");
    let server = nbm_admin::Server::bind(bind_cfg(&env)).await.unwrap();
    wait_note(&env, &format!("doing migration {BLOG} 0\n")).await;
    let stopped = tokio::spawn(server.serve_until(async {}));
    let carried = format!("stopping migration {BLOG} 0\n");
    wait_note(&env, &carried).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(note_text(&env).as_deref(), Some(carried.as_str()));
    std::fs::remove_file(&flush).unwrap();
    stopped.await.unwrap().unwrap();
    assert!(!note(&env).exists(), "{:?}", note_text(&env));
    assert_eq!(
        std::fs::read_to_string(ends_file(&env)).unwrap(),
        format!("{SHOP} 1\n")
    );
    std::fs::remove_file(&blog).unwrap();
}

/// A start that served first and finished its start-up work stops like any other: it does
/// not wait for the store work that is running when the stop comes.
#[tokio::test]
async fn a_stop_after_the_start_up_work_finished_does_not_wait_for_store_work() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    set_note(&env, "");
    let server = nbm_admin::Server::bind(bind_cfg(&env)).await.unwrap();
    wait_started(&server.ctx()).await;
    // Held here, a wait for the store work would never end.
    let held = hold(&env, "stopping");
    let stopped = tokio::time::timeout(Duration::from_secs(10), server.serve_until(async {}));
    stopped.await.expect("the stop waited").unwrap();
    std::fs::remove_file(&held).unwrap();
}

/// A realm tombstoned, but still in the set-aside file because admin ended before it could
/// remove the line, leaves the file at the next start.
#[tokio::test]
async fn a_tombstoned_realm_leaves_the_set_aside_file_at_the_next_start() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    let (admin, rt) = env.start_killable_admin().await;
    let r = admin
        .call(
            "realm.tombstone",
            json!({"realm": "shop", "confirm": "shop"}),
        )
        .await;
    assert_success_envelope("realm.tombstone", &r);
    drop(admin);
    tokio::task::spawn_blocking(move || rt.shutdown_timeout(Duration::from_secs(10)))
        .await
        .unwrap();
    std::fs::write(aside_file(&env), format!("aside migration {SHOP}\n")).unwrap();
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert!(!aside_file(&env).exists());
    assert_eq!(state_of(&admin, "blog").await, "ready");
}

/// A realm whose witness generation was written after the set-aside file (a finalise sealed
/// it) leaves the file at the next start; one set aside after that stays set aside.
#[tokio::test]
async fn a_realm_finalised_after_it_was_set_aside_leaves_the_file_at_the_next_start() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    std::fs::create_dir_all(admin_dir(&env)).unwrap();
    std::fs::write(
        aside_file(&env),
        format!("aside flush {SHOP}\naside flush {BLOG}\n"),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let gen = env.lib(&format!("witness/{SHOP}.gen"));
    let text = std::fs::read(&gen).unwrap();
    std::fs::remove_file(&gen).unwrap();
    std::fs::write(&gen, text).unwrap();
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert_eq!(state_of(&admin, "blog").await, "start_up_failed");
    assert_eq!(
        std::fs::read_to_string(aside_file(&env)).unwrap(),
        format!("aside flush {BLOG}\n")
    );
}

/// The warning and the refusal of a realm set aside say that a kill counts as an end, the box
/// running out of memory included, and what to do about it.
#[tokio::test]
async fn the_set_aside_texts_say_a_kill_counts_and_what_to_do() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing migration {SHOP} 1\n"));
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    let h = admin.call("health", json!({})).await;
    let w = h["result"]["realms"].to_string();
    for want in [
        "out of memory",
        "free memory",
        "exit 137",
        "raise its memory limit",
        "realm.retry_start_up",
        "host restarts",
    ] {
        assert!(w.contains(want), "{want:?} not in {w}");
    }
    let refused = admin.call("member.list", json!({"realm": "shop"})).await;
    assert_error_envelope(&refused);
    let text = refused["error"].to_string();
    for want in ["killed", "out of memory", "raise its memory limit"] {
        assert!(text.contains(want), "{want:?} not in {text}");
    }
}

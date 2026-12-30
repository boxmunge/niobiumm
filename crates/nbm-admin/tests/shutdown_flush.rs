#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The flush admin runs once on the way out: each realm on its own, within its own budget.
mod common;
use common::tick::*;
use common::views::two_realms;
use common::*;
use nbm_admin::shutdown_flush::shutdown_flush;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(10);

fn unflushed(env: &Env, id: &str) -> bool {
    env.lib(&format!("witness/{id}.unflushed"))
        .symlink_metadata()
        .is_ok()
}

#[tokio::test]
async fn shutdown_flush_journals_a_ready_realm_beside_a_store_too_new_one() {
    let (env, _s) = two_realms().await;
    stage_user_created(&env, BLOG);
    let raw = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
    raw.pragma_update(None, "user_version", 99).unwrap();
    drop(raw);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let missed = shutdown_flush(&ctx, LONG, LONG, tokio::time::Instant::now()).await;
    assert!(missed.is_empty(), "{missed:?}");
    assert_eq!(pending(&env, BLOG), 0);
    assert!(events(&env, BLOG).contains(&"user.created".to_owned()));
}

#[tokio::test]
async fn shutdown_flush_names_a_failing_realm_and_journals_the_other() {
    let (env, _s) = two_realms().await;
    stage_user_created(&env, SHOP);
    stage_user_created(&env, BLOG);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let store = env.store_path(SHOP);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o400)).unwrap();
    let missed = shutdown_flush(&ctx, LONG, LONG, tokio::time::Instant::now()).await;
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert_eq!(missed[0].0, rid(SHOP));
    assert_eq!(pending(&env, BLOG), 0);
    assert_eq!(pending(&env, SHOP), 1);
}

#[tokio::test]
async fn shutdown_flush_does_not_let_a_slow_realm_starve_the_other() {
    let (env, _s) = two_realms().await;
    stage_user_created(&env, SHOP);
    stage_user_created(&env, BLOG);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    // The shop realm is busy for longer than its budget.
    let held = ctx.locks.lock(&rid(SHOP)).await;
    let started = Instant::now();
    let missed = shutdown_flush(
        &ctx,
        Duration::from_secs(2),
        LONG,
        tokio::time::Instant::now(),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(8));
    drop(held);
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert_eq!(missed[0].0, rid(SHOP));
    assert!(missed[0].1.contains("did not finish"), "{missed:?}");
    assert_eq!(pending(&env, BLOG), 0);
    assert_eq!(pending(&env, SHOP), 1);
}

#[tokio::test]
async fn shutdown_flush_names_realms_it_has_no_time_left_for() {
    let (env, _s) = two_realms().await;
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let _shop = ctx.locks.lock(&rid(SHOP)).await;
    let _blog = ctx.locks.lock(&rid(BLOG)).await;
    let total = Duration::from_millis(300);
    let missed = shutdown_flush(
        &ctx,
        Duration::from_secs(5),
        total,
        tokio::time::Instant::now(),
    )
    .await;
    let ids: Vec<_> = missed.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), 2, "{missed:?}");
    assert!(missed[1].1.contains("not reached"), "{missed:?}");
}

#[tokio::test]
async fn shutdown_flush_keeps_the_unflushed_record_of_a_realm_it_could_not_flush() {
    let (env, _s) = two_realms().await;
    stage_user_created(&env, SHOP);
    std::fs::write(env.lib(&format!("witness/{SHOP}.unflushed")), b"").unwrap();
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let held = ctx.locks.lock(&rid(SHOP)).await;
    let missed = shutdown_flush(
        &ctx,
        Duration::from_secs(2),
        LONG,
        tokio::time::Instant::now(),
    )
    .await;
    drop(held);
    assert_eq!(missed.len(), 1, "{missed:?}");
    assert!(unflushed(&env, SHOP));
}

#[tokio::test]
async fn shutdown_flush_takes_a_marker_whose_rows_were_already_journaled() {
    let (env, _s) = two_realms().await;
    stage_user_created(&env, SHOP);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    // An earlier flush journaled the row; `front`'s marker for it is still there.
    nbm_admin::flush::flush_realm(&ctx, rid(SHOP))
        .await
        .unwrap();
    let marker = marker(&env, SHOP);
    std::fs::write(&marker, b"").unwrap();
    assert_eq!(pending(&env, SHOP), 0);
    let missed = shutdown_flush(&ctx, LONG, LONG, tokio::time::Instant::now()).await;
    assert!(missed.is_empty(), "{missed:?}");
    assert!(marker.symlink_metadata().is_err());
    assert!(!unflushed(&env, SHOP));
}

/// A finalise that holds its realm, before its intent exists, is left alone: no missed flush.
#[tokio::test]
async fn shutdown_flush_leaves_a_running_finalise_alone() {
    let (env, _s) = two_realms().await;
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let _held = ctx.locks.lock(&rid(SHOP)).await;
    ctx.finalising.lock().unwrap().insert(rid(SHOP));
    let missed = shutdown_flush(
        &ctx,
        Duration::from_millis(300),
        LONG,
        tokio::time::Instant::now(),
    )
    .await;
    assert!(missed.is_empty(), "{missed:?}");
}

fn wal_len(env: &Env, id: &str) -> u64 {
    std::fs::metadata(env.lib(&format!("data/realms/{id}.sqlite-wal")))
        .unwrap()
        .len()
}

#[tokio::test]
async fn the_final_flush_leaves_the_store_standing_alone_and_fronts_later_frames_are_served() {
    let (env, _s) = two_realms().await;
    stage_user_created(&env, BLOG);
    assert!(wal_len(&env, BLOG) > 0);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let missed = shutdown_flush(&ctx, LONG, LONG, tokio::time::Instant::now()).await;
    assert!(missed.is_empty(), "{missed:?}");
    drop(ctx);
    // Folded and emptied, never removed.
    assert_eq!(wal_len(&env, BLOG), 0);
    // Front writes after admin's last fold: committed frames stay in the -wal.
    stage_user_created(&env, BLOG);
    assert!(wal_len(&env, BLOG) > 0);
    let admin = env.start_admin(LONG).await;
    let s = common::views::status_of(&admin, "blog").await;
    assert_eq!(s["state"], "ready", "{s}");
    assert_eq!(pending(&env, BLOG), 0);
    let created = events(&env, BLOG)
        .iter()
        .filter(|e| *e == "user.created")
        .count();
    assert_eq!(created, 2);
}

#[tokio::test]
async fn committed_frames_left_by_a_killed_admin_are_served_by_the_next_start() {
    let (env, _s) = two_realms().await;
    let (admin, rt) = env.start_killable_admin().await;
    let before = common::views::status_of(&admin, "shop").await["users"]["invited"]
        .as_i64()
        .unwrap();
    let v = admin
        .call("invite.create", serde_json::json!({"realm": "shop"}))
        .await;
    common::views::ok("invite.create", &v);
    // Ended as a kill: no final flush, no fold.
    drop(admin);
    common::run_dir::kill(rt).await;
    assert!(
        wal_len(&env, SHOP) > 0,
        "the invite's frames are in the -wal"
    );
    let admin = env.start_admin(LONG).await;
    let s = common::views::status_of(&admin, "shop").await;
    assert_eq!(s["state"], "ready", "{s}");
    assert_eq!(s["users"]["invited"].as_i64().unwrap(), before + 1, "{s}");
}

/// Frames a raw writer leaves in `id`'s `-wal`, as front does while it runs.
fn leave_frames(env: &Env, id: &str) {
    nbm_testkit::raw_store(env.store_path(id))
        .unwrap()
        .execute_batch("PRAGMA wal_autocheckpoint = 0; INSERT INTO rate_buckets VALUES (randomblob(32), 1, 1);")
        .unwrap();
}

#[tokio::test]
async fn a_set_aside_realms_store_is_not_opened_at_stop() {
    let (env, _s) = two_realms().await;
    std::fs::create_dir_all(common::run_dir::admin_dir(&env)).unwrap();
    std::fs::write(
        common::run_dir::aside_file(&env),
        format!("aside migration {SHOP}\n"),
    )
    .unwrap();
    let admin = env.start_admin(LONG).await;
    leave_frames(&env, SHOP);
    leave_frames(&env, BLOG);
    let shop = std::fs::read(env.lib(&format!("data/realms/{SHOP}.sqlite-wal"))).unwrap();
    let missed = shutdown_flush(&admin.ctx, LONG, LONG, tokio::time::Instant::now()).await;
    assert!(missed.is_empty(), "{missed:?}");
    // The ready realm is folded; the set-aside one is left exactly as it was.
    assert_eq!(wal_len(&env, BLOG), 0);
    let after = std::fs::read(env.lib(&format!("data/realms/{SHOP}.sqlite-wal"))).unwrap();
    assert!(after == shop, "the set-aside realm's -wal changed");
}

#[tokio::test]
async fn folds_past_their_deadline_are_skipped_by_name_and_return_at_once() {
    let (env, _s) = two_realms().await;
    leave_frames(&env, SHOP);
    leave_frames(&env, BLOG);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let by = tokio::time::Instant::now() + Duration::from_secs(1);
    let started = Instant::now();
    let kept = nbm_admin::shutdown_flush::fold_flushed(&ctx, &[rid(SHOP), rid(BLOG)], by).await;
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(kept, vec![rid(SHOP), rid(BLOG)]);
    assert!(wal_len(&env, SHOP) > 0 && wal_len(&env, BLOG) > 0);
}

#[tokio::test]
async fn a_wal_past_the_fold_bound_is_skipped_by_name_and_left_as_it_is() {
    let (env, _s) = two_realms().await;
    leave_frames(&env, BLOG);
    // One transaction larger than the bound, in a table the store has.
    nbm_testkit::raw_store(env.store_path(SHOP))
        .unwrap()
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0; \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 80) \
             INSERT INTO journal_outbox (event_json) SELECT zeroblob(256 * 1024) FROM n;",
        )
        .unwrap();
    let big = wal_len(&env, SHOP);
    assert!(big > nbm_admin::shutdown_flush::FOLD_MAX_WAL, "{big}");
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let by = tokio::time::Instant::now() + LONG;
    let kept = nbm_admin::shutdown_flush::fold_flushed(&ctx, &[rid(SHOP), rid(BLOG)], by).await;
    assert_eq!(kept, vec![rid(SHOP)]);
    assert_eq!(wal_len(&env, SHOP), big);
    assert_eq!(wal_len(&env, BLOG), 0);
}

//! Ends of admin during its start-up work are counted per realm, whichever of the realm's
//! steps and whatever ended in between, until that realm's start-up work finishes; ends
//! outside any realm's step are bounded too. Admin's run directory files are taken only as
//! admin's own regular files.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod common;
use common::run_dir::*;
use common::*;
use serde_json::{json, Value};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

async fn two_realms() -> Env {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    env
}

async fn wait_until(what: &str, ok: impl Fn() -> bool) {
    let end = std::time::Instant::now()
        .checked_add(Duration::from_secs(20))
        .unwrap();
    while !ok() {
        assert!(std::time::Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A first start that finishes its work (writing the registry) and is then killed.
async fn first_start(env: &Env) {
    let rt = start_killable(env);
    let sock = admin_dir(env).join("admin.sock");
    wait_until("admin serves", || sock.exists()).await;
    kill(rt).await;
}

fn registry_state(env: &Env, id: &str) -> String {
    let text = std::fs::read_to_string(env.lib("config/registry.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let entry = v["slugs"]
        .as_object()
        .and_then(|m| m.values().find(|e| e["realm_id"] == id))
        .unwrap_or_else(|| panic!("{id} not in {v}"));
    entry["state"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn ends_in_different_steps_of_one_realm_set_it_aside() {
    let env = two_realms().await;
    end_at(
        &env,
        &format!("migration-{SHOP}"),
        &format!("doing migration {SHOP} 0\n"),
    )
    .await;
    end_at(
        &env,
        &format!("flush-{SHOP}"),
        &format!("doing flush {SHOP} 1\n"),
    )
    .await;
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    assert_eq!(state_of(&admin, "blog").await, "ready");
    assert!(!ends_file(&env).exists());
}

#[tokio::test]
async fn ends_alternating_between_realms_set_each_aside() {
    let env = two_realms().await;
    let (m_shop, m_blog) = (format!("migration-{SHOP}"), format!("migration-{BLOG}"));
    end_at(&env, &m_shop, &format!("doing migration {SHOP} 0\n")).await;
    end_at(&env, &m_blog, &format!("doing migration {BLOG} 0\n")).await;
    end_at(&env, &m_shop, &format!("doing migration {SHOP} 1\n")).await;
    end_at(&env, &m_blog, &format!("doing migration {BLOG} 1\n")).await;
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    assert_eq!(state_of(&admin, "blog").await, "start_up_failed");
}

#[tokio::test]
async fn a_count_ends_when_the_realm_start_up_work_finishes() {
    let env = two_realms().await;
    set_note(&env, &format!("doing migration {SHOP} 0\n"));
    // Held in blog's flush: shop's flush has finished, so shop's count is gone.
    let flush = hold(&env, &format!("flush-{BLOG}"));
    let rt = start_killable(&env);
    wait_note(&env, &format!("doing flush {BLOG} 0\n")).await;
    assert!(!std::fs::read_to_string(ends_file(&env))
        .unwrap_or_default()
        .contains(SHOP));
    kill(rt).await;
    std::fs::remove_file(&flush).unwrap();
    end_at(
        &env,
        &format!("migration-{SHOP}"),
        &format!("doing migration {SHOP} 0\n"),
    )
    .await;
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert_eq!(state_of(&admin, "blog").await, "ready");
    assert!(!ends_file(&env).exists(), "the whole work finished");
}

#[tokio::test]
async fn two_ends_outside_any_realm_step_set_every_realm_aside() {
    let env = two_realms().await;
    // Held where the work has begun and no realm step runs: an end there is outside any step.
    end_at(&env, "start-up", "").await;
    // The second start counts the first end as its work begins, then ends there too.
    let held = hold(&env, "start-up");
    let rt = start_killable(&env);
    let ends = ends_file(&env);
    wait_until("the first end is counted", || {
        std::fs::read_to_string(&ends).is_ok_and(|t| t == "outside 1\n")
    })
    .await;
    kill(rt).await;
    std::fs::remove_file(&held).unwrap();
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    assert_eq!(state_of(&admin, "blog").await, "start_up_failed");
    let h = admin.call("health", json!({})).await;
    assert!(h["result"]["realms"]
        .to_string()
        .contains("outside any realm's own step"));
}

#[tokio::test]
async fn planted_links_in_the_run_dir_are_not_followed_and_admin_serves() {
    let env = two_realms().await;
    std::fs::create_dir_all(admin_dir(&env)).unwrap();
    let target = env.root.join("elsewhere");
    std::fs::write(&target, format!("aside flush {SHOP}\n")).unwrap();
    std::os::unix::fs::symlink(&target, aside_file(&env)).unwrap();
    std::os::unix::fs::symlink(&target, admin_dir(&env).join("starting.new")).unwrap();
    std::os::unix::fs::symlink(&target, ends_file(&env)).unwrap();
    set_note(&env, &format!("doing migration {SHOP} 0\n"));
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        format!("aside flush {SHOP}\n")
    );
}

#[tokio::test]
async fn a_realm_set_aside_is_marked_for_front_when_the_registry_cannot_be_rebuilt() {
    let env = two_realms().await;
    first_start(&env).await;
    // blog has no configuration and no journal to read its gate hosts from, so the registry
    // can't be derived; shop is set aside at this start.
    std::fs::remove_file(env.lib(&format!("config/{BLOG}.json"))).unwrap();
    std::fs::remove_file(env.journal_path(BLOG)).unwrap();
    assert_eq!(registry_state(&env, SHOP), "ready");
    set_note(&env, &format!("doing flush {SHOP} 1\n"));
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "start_up_failed");
    assert_eq!(registry_state(&env, SHOP), "awaiting_finalise");
}

#[tokio::test]
async fn health_says_front_still_serves_a_realm_set_aside_while_the_registry_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    let env = two_realms().await;
    first_start(&env).await;
    let config = env.lib("config");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(config.join("probe"), b"").is_ok() {
        eprintln!("skipped: this user writes through directory modes");
        return;
    }
    set_note(&env, &format!("doing flush {SHOP} 1\n"));
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    let h = admin.call("health", json!({})).await;
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
    let realms = h["result"]["realms"].to_string();
    assert!(realms.contains("Front still serves this realm"), "{realms}");
}

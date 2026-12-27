//! Start-up on a full disk with nothing new writable in admin's run directory: the start-up
//! work still finishes, a realm whose step ended the last two starts is still held aside,
//! and removing access still works. One test, as free space comes from a process-wide hook.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::run_dir::*;
use common::*;
use nbm_testkit::assert_success_envelope;
use nbm_testkit::seed::member_sql;
use serde_json::json;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);
const U: &str = "01jf1000000000000000000001";

/// Directories stand where admin writes its run-directory files before renaming them, so
/// every rewrite of the note, the set-aside file and the ends file fails.
fn block_rewrites(env: &Env) {
    for name in ["starting.new", "set-aside.new", "ends.new"] {
        std::fs::create_dir_all(admin_dir(env).join(name)).unwrap();
    }
}

#[tokio::test]
async fn start_up_finishes_and_access_can_be_removed_when_nothing_can_be_written() {
    let free = std::env::temp_dir().join(format!("nbm-free-{}", std::process::id()));
    std::fs::write(&free, "0").unwrap();
    std::env::set_var("NBM_TEST_JOURNAL_FREE_FILE", &free);

    // A clean start: the work runs before serving, every step unnoted.
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    rusqlite::Connection::open(env.store_path(SHOP))
        .unwrap()
        .execute_batch(&member_sql(U, "Una", false, 1, 1))
        .unwrap();
    std::fs::write(env.lib("journal/space-reserve"), b"reserved").unwrap();
    block_rewrites(&env);
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "shop").await, "ready");
    let r = admin
        .call("member.disable", json!({"realm": "shop", "user_id": U}))
        .await;
    assert_success_envelope("member.disable", &r);
    drop(admin);

    // A start after blog's step ended the last two: blog is held aside although the file
    // can't be rewritten, and the others come up.
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    set_note(&env, &format!("doing flush {BLOG} 1\n"));
    block_rewrites(&env);
    let admin = env.start_admin(LONG).await;
    wait_started(&admin.ctx).await;
    assert_eq!(state_of(&admin, "blog").await, "start_up_failed");
    assert_eq!(state_of(&admin, "shop").await, "ready");
    assert!(!aside_file(&env).exists());
    std::env::remove_var("NBM_TEST_JOURNAL_FREE_FILE");
    let _ = std::fs::remove_file(&free);
}

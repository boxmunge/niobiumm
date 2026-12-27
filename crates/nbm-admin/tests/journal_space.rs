#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Free space where admin journals (spec §4.3 "Journal space"): a plain flush stops while
//! free space is under the flush stop, and recovery may use the space reserve. One test, as
//! the free space comes from a process-wide test hook.
mod common;
use common::tick::*;
use common::*;
use nbm_admin::flush::{flush_realm, Flush};
use nbm_admin::recover_realm;
use nbm_admin::tick::run_tick_once;
use nbm_journal::{write_intent, IntentRecord, JournalFile};
use serde_json::Value;

#[tokio::test]
async fn plain_flushes_stop_under_the_flush_stop_and_recovery_may_use_the_reserve() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let clock = Moving::at(1_766_100_000);
    let ctx = ctx_for(&env, clock.clone()).await;
    let free = env.root.join("free-bytes");
    std::env::set_var("NBM_TEST_JOURNAL_FREE_FILE", &free);
    let id = rid(SHOP);

    // Under the stop: the rows stay staged, with the realm's unflushed record set.
    let stop = nbm_admin::space::FLUSH_STOP_BYTES;
    std::fs::write(&free, (stop - 1).to_string()).unwrap();
    stage_user_created(&env, SHOP);
    touch(&env, SHOP);
    assert_eq!(flush_realm(&ctx, id).await.unwrap(), Flush::SpaceLow);
    assert_eq!(pending(&env, SHOP), 1);
    assert!(env.lib(&format!("witness/{SHOP}.unflushed")).exists());

    // Room again: journaled.
    std::fs::write(&free, stop.to_string()).unwrap();
    assert_eq!(flush_realm(&ctx, id).await.unwrap(), Flush::Done);
    assert_eq!(pending(&env, SHOP), 0);
    assert_eq!(events(&env, SHOP).last().unwrap(), "user.created");

    // Under the stop with nothing staged: flushed, with no unflushed record left behind.
    std::fs::write(&free, (stop - 1).to_string()).unwrap();
    assert_eq!(flush_realm(&ctx, id).await.unwrap(), Flush::Done);
    assert!(!env.lib(&format!("witness/{SHOP}.unflushed")).exists());
    std::fs::write(&free, stop.to_string()).unwrap();

    // An interrupted op with the filesystem full: recovery releases the reserve to finish.
    let reserve = env.lib("journal/space-reserve");
    std::fs::write(&reserve, b"reserved").unwrap();
    std::fs::write(&free, "0").unwrap();
    let head = JournalFile::open(&env.journal_path(SHOP)).unwrap().head();
    let rec = IntentRecord {
        op: "member.enable".into(),
        args_redacted: Value::Null,
        target_config: None,
        head_before: head,
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: "lines_built".into(),
        kids: Vec::new(),
        rows: None,
    };
    write_intent(&env.lib("witness"), &id, &rec).unwrap();
    assert!(recover_realm(&ctx, id).await.is_some());
    assert!(!reserve.exists(), "recovery may use the reserve");

    // Free space that can't be measured stops a plain flush as low space does.
    std::fs::write(&free, "unknown").unwrap();
    stage_user_created(&env, SHOP);
    assert_eq!(flush_realm(&ctx, id).await.unwrap(), Flush::SpaceLow);
    assert_eq!(pending(&env, SHOP), 1);
    std::fs::write(&free, stop.to_string()).unwrap();
    assert_eq!(flush_realm(&ctx, id).await.unwrap(), Flush::Done);

    // Under the flush stop an operator's key change goes ahead without draining the backlog:
    // its commit takes one batch ahead of its line and leaves the rest staged.
    let batch = i64::try_from(nbm_journal::OUTBOX_BATCH).unwrap();
    let stage_many = |n: i64| {
        for k in 0..n {
            let row = serde_json::json!({"event": "user.created",
                "subject": {"user_id": format!("01jf00000000000000002{k:05}")},
                "claimed_at": NOW, "claimed_actor": {"kind": "system"}});
            stage_raw(&env, SHOP, row.to_string().as_bytes());
        }
    };
    stage_many(2 * batch + 10);
    let lines = events(&env, SHOP).len();
    std::fs::write(&free, (stop - 1).to_string()).unwrap();
    let r = call(&ctx, "keys.rotate", serde_json::json!({"realm": "shop"})).await;
    assert!(r["error"].is_null(), "{r}");
    assert_eq!(pending(&env, SHOP), batch + 10);
    assert_eq!(
        events(&env, SHOP).len(),
        lines + usize::try_from(batch).unwrap() + 1
    );
    assert_eq!(events(&env, SHOP).last().unwrap(), "keys.rotated");

    // The tick's scheduled rotation waits under the flush stop: no intent, no line. Its
    // retirement of the previous key, which journals no line of its own, goes ahead and
    // takes at most one batch of the staged rows with it.
    clock.set(1_766_100_000 + 91 * 86_400);
    let rotated = events(&env, SHOP)
        .iter()
        .filter(|e| *e == "keys.rotated")
        .count();
    let report = run_tick_once(&ctx).await;
    assert!(report.rotated.is_empty(), "{report:?}");
    assert_eq!(report.retired.len(), 1, "{report:?}");
    assert!(
        report
            .failures
            .iter()
            .any(|(_, f)| f.starts_with("key rotation")),
        "{report:?}"
    );
    assert!(pending(&env, SHOP) < batch + 10);
    let after = events(&env, SHOP);
    assert_eq!(
        after.iter().filter(|e| *e == "keys.rotated").count(),
        rotated
    );
    assert!(!nbm_journal::witness_intent_path(&env.lib("witness"), &id).exists());
    // With room again the tick rotates, journaling the backlog first.
    std::fs::write(&free, stop.to_string()).unwrap();
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.rotated, vec![id], "{report:?}");
    assert_eq!(pending(&env, SHOP), 0);
    assert_eq!(events(&env, SHOP).last().unwrap(), "keys.rotated");

    // An op journals the rows staged ahead of it only while free space stays at or above the
    // reserve's size: past one batch, it is refused and the rows stay staged. An op that
    // removes access may use the reserve's room, down to its margin.
    let member = "01jf0000000000000000000020";
    rusqlite::Connection::open(env.store_path(SHOP))
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO users VALUES ('{member}', randomblob(16), 'm', 'active', 0, 1, 1);"
        ))
        .unwrap();
    let staged = i64::try_from(nbm_journal::OUTBOX_BATCH).unwrap() + 10;
    for n in 0..staged {
        let row = serde_json::json!({"event": "user.created",
            "subject": {"user_id": format!("01jf00000000000000001{n:05}")},
            "claimed_at": NOW, "claimed_actor": {"kind": "system"}});
        stage_raw(&env, SHOP, row.to_string().as_bytes());
    }
    let lines = events(&env, SHOP).len();
    let member_args = serde_json::json!({"realm": "shop", "user_id": member});
    let margin = nbm_admin::space::REVOKE_MARGIN_BYTES;
    std::fs::write(&reserve, b"reserved").unwrap();
    std::fs::write(&free, (nbm_admin::space::RESERVE_BYTES - 1).to_string()).unwrap();
    let r = call(&ctx, "member.enable", member_args.clone()).await;
    assert_eq!(r["error"]["code"], "conflict", "{r}");
    assert_eq!(pending(&env, SHOP), staged);
    assert_eq!(events(&env, SHOP).len(), lines);
    std::fs::write(&free, (margin - 1).to_string()).unwrap();
    let r = call(&ctx, "member.disable", member_args.clone()).await;
    assert_eq!(r["error"]["code"], "conflict", "{r}");
    assert_eq!(pending(&env, SHOP), staged);
    assert_eq!(events(&env, SHOP).len(), lines);
    std::fs::write(&reserve, b"reserved").unwrap();
    std::fs::write(&free, margin.to_string()).unwrap();
    let r = call(&ctx, "member.disable", member_args).await;
    assert!(r["error"].is_null(), "{r}");
    assert_eq!(pending(&env, SHOP), 0);
    assert_eq!(events(&env, SHOP).last().unwrap(), "user.disabled");
    assert!(
        !reserve.exists(),
        "a change that removes access uses the reserve"
    );

    // export.snapshot journals the rows staged ahead of its copy as a plain flush does: under
    // the flush stop they stay staged, the reserve is kept, and nothing is exported.
    std::fs::write(&reserve, b"reserved").unwrap();
    std::fs::write(&free, (nbm_admin::space::RESERVE_BYTES - 1).to_string()).unwrap();
    stage_user_created(&env, SHOP);
    let shop = serde_json::json!({"realm": "shop"});
    let r = call(&ctx, "export.snapshot", shop.clone()).await;
    assert_eq!(r["error"]["code"], "conflict", "{r}");
    assert_eq!(pending(&env, SHOP), 1);
    assert!(
        reserve.exists(),
        "a copy's flush never releases the reserve"
    );
    std::fs::write(&free, stop.to_string()).unwrap();
    let r = call(&ctx, "export.snapshot", shop).await;
    assert!(r["error"].is_null(), "{r}");
    assert_eq!(pending(&env, SHOP), 0);
    assert_eq!(events(&env, SHOP).last().unwrap(), "snapshot.taken");
    std::env::remove_var("NBM_TEST_JOURNAL_FREE_FILE");
}

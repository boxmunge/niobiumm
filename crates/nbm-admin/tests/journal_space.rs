#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Free space where admin journals (spec §4.3 "Journal space"): a plain flush stops while
//! free space is under the flush stop, and recovery may use the space reserve. One test, as
//! the free space comes from a process-wide test hook.
mod common;
use common::tick::*;
use common::*;
use nbm_admin::flush::{flush_realm, Flush};
use nbm_admin::recover_realm;
use nbm_journal::{write_intent, IntentRecord, JournalFile};
use serde_json::Value;

#[tokio::test]
async fn plain_flushes_stop_under_the_flush_stop_and_recovery_may_use_the_reserve() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let ctx = ctx_for(&env, Moving::at(1_766_100_000)).await;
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
    std::env::remove_var("NBM_TEST_JOURNAL_FREE_FILE");
}

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! Rows staged while `export.snapshot` copies are journaled ahead of `snapshot.taken` only
//! while free space for the journal stays at or above the space reserve's size, measured
//! again before each batch. Alone in its binary: it sets the process's free-space hook.
mod common;
use common::run_dir::admin_dir;
use common::tick::{call, ctx_for, pending, Moving, USER};
use common::views::two_realms;
use common::{rid, NOW, SHOP};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn write_free(file: &std::path::Path, bytes: u64) {
    let tmp = file.with_extension("new");
    std::fs::write(&tmp, bytes.to_string()).unwrap();
    std::fs::rename(&tmp, file).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rows_staged_during_the_copy_are_drained_only_while_there_is_room() {
    let (env, _signer) = two_realms().await;
    {
        let c = rusqlite::Connection::open(env.store_path(SHOP)).unwrap();
        let tx = c.unchecked_transaction().unwrap();
        for n in 0..2500u32 {
            tx.execute(
                "INSERT INTO users VALUES (?1, ?2, ?3, 'active', 0, 1, 1)",
                rusqlite::params![
                    format!("fat{n:023}"),
                    (u128::from(n) | (1 << 120)).to_be_bytes().to_vec(),
                    "n".repeat(1200)
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let free = env.root.join("free");
    write_free(&free, 1 << 40);
    std::env::set_var("NBM_TEST_JOURNAL_FREE_FILE", &free);
    std::fs::create_dir_all(admin_dir(&env)).unwrap();
    std::fs::write(admin_dir(&env).join("test-copy-step-pause-ms"), "1500").unwrap();
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    let export = {
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move { call(&ctx, "export.snapshot", json!({"realm": "shop"})).await })
    };
    let until = Instant::now() + Duration::from_secs(20);
    while !std::fs::read_dir(env.lib("export")).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".partial-")
    }) {
        assert!(Instant::now() < until, "the copy never began");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // While the store is copied, a dozen batches are staged.
    {
        let mut store = nbm_store::open_store(
            &env.store_path(SHOP),
            &rid(SHOP),
            nbm_store::OpenMode::Front,
        )
        .unwrap();
        let row = json!({"event": "user.created", "subject": {"user_id": USER},
            "claimed_at": NOW, "claimed_actor": {"kind": "system"}})
        .to_string();
        store
            .write_tx(|tx| {
                for _ in 0..3072 {
                    nbm_store::outbox::stage(tx, row.as_bytes())?;
                }
                Ok(())
            })
            .unwrap();
    }
    // From now on what the journal grows by comes out of free space that starts a little
    // over the reserve's size, as on a filesystem filling up.
    let journal = env.journal_path(SHOP);
    let base = std::fs::metadata(&journal).unwrap().len();
    let start = nbm_admin::space::RESERVE_BYTES + 150_000;
    write_free(&free, start);
    let done = Arc::new(AtomicBool::new(false));
    let shrink = {
        let (free, journal, done) = (free.clone(), journal.clone(), Arc::clone(&done));
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let grown = std::fs::metadata(&journal)
                    .unwrap()
                    .len()
                    .saturating_sub(base);
                write_free(&free, start.saturating_sub(grown));
                std::thread::sleep(Duration::from_millis(1));
            }
        })
    };
    let v = export.await.unwrap();
    done.store(true, Ordering::SeqCst);
    shrink.join().unwrap();
    std::env::remove_var("NBM_TEST_JOURNAL_FREE_FILE");
    assert_eq!(v["error"]["code"], "conflict", "{v}");
    assert!(pending(&env, SHOP) > 0, "every staged row was journaled");
}

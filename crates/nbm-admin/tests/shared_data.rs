#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Admin's work in the data directory it shares with `front`: the marker poll, stray store
//! names and the store clean-up of a tombstone.
mod common;
use common::tick::*;
use common::*;
use nbm_admin::flusher::{poll_markers, MarkerLog, MAX_PER_POLL};
use nbm_admin::tick::run_tick_once;
use nbm_admin::Ctx;
use nbm_proto::SignerClient;
use serde_json::json;

async fn shop() -> (Env, SignerClient, Ctx) {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    (env, signer, ctx)
}

fn entries(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[tokio::test]
async fn marker_dir_replaced_by_a_symlink_is_not_followed() {
    let (env, _s, ctx) = shop().await;
    let dir = env.lib("data/outbox-pending");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    std::os::unix::fs::symlink(env.lib("journal"), &dir).unwrap();
    let journal = env.journal_path(SHOP);
    assert!(journal.exists());
    let report = poll_markers(&ctx, &mut MarkerLog::default()).await;
    assert!(report.refused.is_some(), "{report:?}");
    assert!(journal.exists(), "the poll removed a file through the link");
    assert!(env.lib("journal/instance.jsonl").exists());
}

#[tokio::test]
async fn a_poll_looks_at_a_bounded_number_of_markers() {
    let (env, _s, ctx) = shop().await;
    for i in 0..MAX_PER_POLL + 5 {
        touch(&env, &format!("junk-{i}"));
    }
    let dir = env.lib("data/outbox-pending");
    let report = poll_markers(&ctx, &mut MarkerLog::default()).await;
    assert!(report.more);
    assert_eq!(report.ignored.len(), MAX_PER_POLL);
    assert_eq!(entries(&dir), 5);
    let report = poll_markers(&ctx, &mut MarkerLog::default()).await;
    assert!(!report.more);
    assert_eq!(entries(&dir), 0);
}

#[tokio::test]
async fn a_known_realms_marker_is_found_among_many_other_entries() {
    let (env, _s, ctx) = shop().await;
    let dir = env.lib("data/outbox-pending");
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..MAX_PER_POLL * 16 {
        std::fs::write(dir.join(format!("{i:05}")), b"").unwrap();
    }
    touch(&env, SHOP);
    let report = poll_markers(&ctx, &mut MarkerLog::default()).await;
    assert!(report.more);
    assert_eq!(report.flushed, vec![rid(SHOP)]);
    assert!(!marker(&env, SHOP).exists());
}

#[tokio::test]
async fn a_marker_that_is_a_directory_is_removed() {
    let (env, _s, ctx) = shop().await;
    let sub = marker(&env, "sub");
    std::fs::create_dir_all(sub.join("deeper")).unwrap();
    std::fs::write(sub.join("deeper/f"), b"").unwrap();
    std::os::unix::fs::symlink(env.lib("journal"), sub.join("link")).unwrap();
    poll_markers(&ctx, &mut MarkerLog::default()).await;
    assert!(!sub.exists());
    assert!(env.journal_path(SHOP).exists());
}

#[tokio::test]
async fn marker_names_are_reported_on_one_line() {
    let (env, _s, ctx) = shop().await;
    touch(&env, "a\nadmin: done");
    let report = poll_markers(&ctx, &mut MarkerLog::default()).await;
    assert_eq!(report.ignored, vec!["a\\nadmin: done".to_owned()]);
    assert!(!marker(&env, "a\nadmin: done").exists());
}

#[tokio::test]
async fn stray_store_names_are_bounded_and_on_one_line() {
    let (env, _s, ctx) = shop().await;
    let realms = env.lib("data/realms");
    for i in 0..40 {
        std::fs::write(realms.join(format!("x{i:02}.sqlite")), b"").unwrap();
    }
    std::fs::write(realms.join("a\nb.sqlite"), b"").unwrap();
    let report = run_tick_once(&ctx).await;
    assert_eq!(report.unknown_stores.len(), 32);
    assert!(report.unknown_stores.iter().all(|n| !n.contains('\n')));
    let h = call(&ctx, "health", json!({})).await;
    let warnings = h["result"]["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 33, "{warnings:?}");
    assert!(warnings[32]["message"]
        .as_str()
        .unwrap()
        .contains("9 more files"));
}

#[tokio::test]
async fn tombstone_drops_the_keys_and_clears_whatever_sits_at_the_store_names() {
    let (env, _s, ctx) = shop().await;
    let shm = env.lib(&format!("data/realms/{SHOP}.sqlite-shm"));
    let _ = std::fs::remove_file(&shm);
    std::fs::create_dir_all(shm.join("inner")).unwrap();
    let journal = env.lib(&format!("data/realms/{SHOP}.sqlite-journal"));
    let _ = std::fs::remove_file(&journal);
    std::fs::write(&journal, b"x").unwrap();
    let r = call(
        &ctx,
        "realm.tombstone",
        json!({"realm": "shop", "confirm": "shop"}),
    )
    .await;
    assert!(r["ok"].as_bool().unwrap_or(false), "{r}");
    assert!(
        !env.lib(&format!("keys/{SHOP}")).exists(),
        "the keys stayed"
    );
    for suffix in ["", "-wal", "-shm"] {
        let p = env.lib(&format!("data/realms/{SHOP}.sqlite{suffix}"));
        assert!(
            std::fs::symlink_metadata(&p).is_err(),
            "{} left",
            p.display()
        );
    }
    // Whatever holds the journal name stays until the next start, which removes it.
    assert!(journal.exists());
    let live = std::collections::BTreeSet::new();
    assert_eq!(
        nbm_admin::shared_dir::remove_left_placeholders(&ctx.paths, &live),
        1
    );
    assert!(std::fs::symlink_metadata(&journal).is_err());
}

/// A tombstone leaves admin's placeholder at the journal name while admin runs, so a read
/// of the realm already under way never finds another file there; the next start removes
/// it, and leaves a live realm's placeholder, and one beside a store, alone.
#[tokio::test]
async fn tombstone_keeps_the_placeholder_until_the_next_start() {
    let (env, _s, ctx) = shop().await;
    let journal = env.lib(&format!("data/realms/{SHOP}.sqlite-journal"));
    assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
    let r = call(
        &ctx,
        "realm.tombstone",
        json!({"realm": "shop", "confirm": "shop"}),
    )
    .await;
    assert!(r["ok"].as_bool().unwrap_or(false), "{r}");
    assert!(!env.lib(&format!("data/realms/{SHOP}.sqlite")).exists());
    assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
    let realms = env.lib("data/realms");
    let other = "rlm_01jf0000000000000000000077";
    std::fs::write(realms.join(format!("{other}.sqlite")), b"").unwrap();
    std::fs::write(realms.join(format!("{other}.sqlite-journal")), b"").unwrap();
    let kept = "rlm_01jf0000000000000000000078";
    std::fs::write(realms.join(format!("{kept}.sqlite-journal")), b"").unwrap();
    let live = std::collections::BTreeSet::from([kept.to_owned()]);
    assert_eq!(
        nbm_admin::shared_dir::remove_left_placeholders(&ctx.paths, &live),
        1
    );
    assert!(std::fs::symlink_metadata(&journal).is_err());
    assert!(realms.join(format!("{other}.sqlite-journal")).exists());
    assert!(realms.join(format!("{kept}.sqlite-journal")).exists());
}

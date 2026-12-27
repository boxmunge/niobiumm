#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A store put back while changes `front` staged in the store it replaced were not yet
//! journaled: finalise can't re-apply them, so it asks for the gap to be accepted instead
//! of reporting a complete journal.
mod common;
use common::apply::*;
use common::restore::*;
use common::Env;
use nbm_testkit::seed::{member_sql, staged_sql};
use serde_json::json;

const U: &str = "01jf1000000000000000000001";

fn sql(env: &Env, id: &str, q: &str) {
    rusqlite::Connection::open(env.store_path(id))
        .unwrap()
        .execute_batch(q)
        .unwrap();
}

fn refused_field(v: &serde_json::Value) -> Option<String> {
    refused(v).1
}

#[tokio::test]
async fn finalise_asks_to_accept_changes_staged_but_not_journaled() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    sql(&l.env, &id, &member_sql(U, "Una", false, 1, 1));
    let snap = snapshot(&l, "shop").await;
    // While admin isn't flushing, `front` disables U and leaves its marker.
    let disabled = json!({"user_id": U});
    let staged = staged_sql("user.disabled", &disabled, common::NOW);
    let q = format!("UPDATE users SET state = 'disabled' WHERE user_id = '{U}';{staged}");
    sql(&l.env, &id, &q);
    // The marker is placed on the copy, so the live admin's flusher never sees it.
    let r = restore(&l.env, &id, &snap, Signer::Plain, |env| {
        let marker = env.lib("data/outbox-pending");
        std::fs::create_dir_all(&marker).unwrap();
        std::fs::write(marker.join(&id), b"").unwrap();
    })
    .await;
    let gap = Some("/args/accept_journal_gap".to_owned());
    let first = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused_field(&first), gap, "{first}");
    // The flusher consumes the marker; the evidence stays in the witness directory.
    let mut log = nbm_admin::flusher::MarkerLog::default();
    nbm_admin::flusher::poll_markers(&r.admin.ctx, &mut log).await;
    assert!(!r.env.lib(&format!("data/outbox-pending/{id}")).exists());
    let record = r.env.lib(&format!("witness/{id}.unflushed"));
    assert!(record.exists());
    let again = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused_field(&again), gap, "{again}");
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    let res = ok("restore.finalise", &finalise(&r.admin, args).await);
    assert_eq!(res["journal"], "gap", "{res}");
    assert!(!record.exists());
    // The journal was whole: nothing was set aside.
    let journal_dir = std::fs::read_dir(r.env.lib("journal")).unwrap();
    assert!(journal_dir
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .all(|n| !n.contains("superseded")));
    common::crash::assert_consistent(&r.env, &id);
}

#[tokio::test]
async fn a_flush_that_empties_the_outbox_clears_the_evidence() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    sql(&l.env, &id, &member_sql(U, "Una", false, 1, 1));
    let staged = staged_sql("user.disabled", &json!({"user_id": U}), common::NOW);
    sql(&l.env, &id, &staged);
    let record = l.env.lib(&format!("witness/{id}.unflushed"));
    std::fs::write(&record, b"").unwrap();
    nbm_admin::flush::flush_realm(&l.admin.ctx, common::rid(&id))
        .await
        .unwrap();
    assert!(!record.exists());
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let res = ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    assert_eq!(res["journal"], "complete", "{res}");
}

#[tokio::test]
async fn a_record_left_by_an_earlier_version_is_cleared_at_start_up() {
    // An earlier version keeps no such record, so one it ran past is stale. Start-up flushes
    // every ready realm, and a flush that leaves the outbox empty clears it.
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(
        &mut signer,
        common::SHOP,
        "shop",
        common::RealmOpts::default(),
    )
    .await;
    let record = env.lib(&format!("witness/{}.unflushed", common::SHOP));
    std::fs::write(&record, b"").unwrap();
    let _admin = env.start_admin(std::time::Duration::from_secs(30)).await;
    assert!(!record.exists());
}

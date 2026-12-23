#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Restores with a cut: a snapshot taken after the cut can't be finalised, neither against
//! this call's `replay_until_seq` nor against an earlier finalise's cut.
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

fn attested_seq(snapshot: &std::path::Path) -> u64 {
    let c = rusqlite::Connection::open(snapshot).unwrap();
    let n: i64 = c
        .query_row("SELECT attested_head_seq FROM meta", [], |r| r.get(0))
        .unwrap();
    u64::try_from(n).unwrap()
}

#[tokio::test]
async fn snapshots_taken_after_a_cut_are_refused() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    sql(&l.env, &id, &member_sql(U, "Una", false, 1, 1));
    let before = snapshot(&l, "shop").await;
    // The cut is the snapshot's own `snapshot.taken` line, right after the head it attests.
    let cut = attested_seq(&before) + 1;
    // After the cut `front` makes U a realm admin, and a snapshot is taken.
    let grant = staged_sql("realm_admin.granted", &json!({"user_id": U}), common::NOW);
    let q = format!("UPDATE users SET realm_admin = 1 WHERE user_id = '{U}';{grant}");
    sql(&l.env, &id, &q);
    nbm_admin::flush::flush_realm(&l.admin.ctx, common::rid(&id))
        .await
        .unwrap();
    // Export names carry the second; the second export must fall in a later one.
    let second =
        |t: std::time::SystemTime| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let taken = second(std::time::SystemTime::now());
    while second(std::time::SystemTime::now()) == taken {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let during = snapshot(&l, "shop").await;
    assert!(attested_seq(&during) > cut);
    let admin_flag = format!("SELECT realm_admin FROM users WHERE user_id = '{U}'");
    let flag = |env: &Env| -> i64 {
        let c = rusqlite::Connection::open(env.store_path(&id)).unwrap();
        c.query_row(&admin_flag, [], |r| r.get(0)).unwrap()
    };
    // The snapshot from after the cut, against the cut: refused.
    let r = restore(&l.env, &id, &during, Signer::Plain, |_| {}).await;
    let cut_args = json!({"realm": "shop", "replay_until_seq": cut});
    let e = finalise(&r.admin, cut_args.clone()).await;
    assert_eq!(
        refused(&e).1.as_deref(),
        Some("/args/replay_until_seq"),
        "{e}"
    );
    // The snapshot from before: the grant is rejected.
    let r = restore(&r.env, &id, &before, Signer::Plain, |_| {}).await;
    let res = ok("restore.finalise", &finalise(&r.admin, cut_args).await);
    assert_eq!(res["journal_entries_rejected"], 1, "{res}");
    assert_eq!(flag(&r.env), 0);
    // Later, the snapshot from after the cut, without a cut: still refused.
    let again = restore(&r.env, &id, &during, Signer::Plain, |_| {}).await;
    let e = finalise(&again.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused(&e).1.as_deref(), Some("/args/realm"), "{e}");
    assert_eq!(flag(&again.env), 1, "nothing changed");
}

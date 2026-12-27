#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! An operation interrupted before the store was put back: recovery can't finish it on the
//! restored store, and `restore.finalise` takes it over instead of refusing for good.
mod common;
use common::apply::*;
use common::crash::{arm, disarm, SERIAL};
use common::restore::*;
use common::Env;
use nbm_testkit::seed::member_sql;
use serde_json::json;

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";

fn count(env: &Env, id: &str, q: &str) -> i64 {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.query_row(q, [], |r| r.get(0)).unwrap()
}

fn set_aside(env: &Env, id: &str) -> usize {
    let prefix = format!("{id}.intent.superseded-");
    std::fs::read_dir(env.lib("witness"))
        .unwrap()
        .filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with(&prefix)
        })
        .count()
}

#[tokio::test]
async fn finalise_takes_over_an_interrupted_op_and_replays_its_lines() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let seed = [
        member_sql(U, "Una", false, 1, 1),
        member_sql(V, "Vic", false, 1, 2),
    ]
    .concat();
    rusqlite::Connection::open(l.env.store_path(&id))
        .unwrap()
        .execute_batch(&seed)
        .unwrap();
    let snap = snapshot(&l, "shop").await;
    // A journaled change after the snapshot puts the witness head ahead of it.
    let disable = |u: &str| json!({"realm": "shop", "user_id": u});
    ok(
        "member.disable",
        &l.admin.call("member.disable", disable(V)).await,
    );
    // Admin stops with U's disable recorded in its intent but not yet journaled.
    let crashed = Env::new();
    let fired = arm("commit.intent_written", &l.env, &crashed);
    let _ = l.admin.call("member.disable", disable(U)).await;
    disarm();
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    let r = restore(&crashed, &id, &snap, Signer::Plain, |_| {}).await;
    let refused = (
        id.clone(),
        "member.disable".to_owned(),
        "refused".to_owned(),
    );
    assert_eq!(r.admin.recovery, vec![refused]);
    let res = ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    assert_eq!(res["journal"], "complete", "{res}");
    assert_eq!(res["users_disabled_by_replay"], 2, "{res}");
    let disabled = "SELECT COUNT(*) FROM users WHERE state = 'disabled'";
    assert_eq!(count(&r.env, &id, disabled), 2);
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    assert_eq!(set_aside(&r.env, &id), 1);
    common::crash::assert_consistent(&r.env, &id);
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! An interrupted op that ends a client's enrolments still ends them once recovery rolls it
//! forward (contract §6.5, §6.10, spec §10).
mod common;
use common::apply::*;
use common::crash::{arm, disarm, restart, Restarted, SERIAL};
use common::Env;
use serde_json::{json, Value};

fn exec(env: &Env, id: &str, sql: &str) {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.execute_batch(sql).unwrap();
}

fn live_enrolments(env: &Env, id: &str) -> i64 {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.query_row(
        "SELECT COUNT(*) FROM invites WHERE client_id IS NOT NULL AND consumed_at IS NULL \
         AND voided_at IS NULL",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn with_enrolment(on: bool) -> Value {
    let mut s = shop_spec();
    if on {
        s["clients"][0]["enrolment"] = json!({"roles": ["member"]});
    }
    s
}

/// `shop` with enrolment on its client and two outstanding enrolments of it.
async fn enrolling_shop(l: &Live) -> String {
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let cid = r["secret"]["client_id"].as_str().unwrap().to_owned();
    ok(
        "realm.apply",
        &l.apply(args("shop", 1, with_enrolment(true), None)).await,
    );
    let row = |n: u8| {
        format!(
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, \
             created_at, expires_at, client_id) VALUES \
             ('inv_01jf00000000000000000000{n:02}', randomblob(32), '[\"member\"]', 0, '{cid}', \
             1, 99999999999, '{cid}');"
        )
    };
    exec(&l.env, &id, &format!("{}{}", row(1), row(2)));
    assert_eq!(live_enrolments(&l.env, &id), 2);
    id
}

async fn crash_during(l: &Live, point: &'static str, op: &str, a: Value) -> Restarted {
    let copy = Env::new();
    let fired = arm(point, &l.env, &copy);
    let reply = l.admin.call(op, a).await;
    disarm();
    ok(op, &reply);
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst), "{point}");
    restart(copy).await
}

fn rolled_forward(r: &Restarted, id: &str, op: &str) {
    assert_eq!(
        r.admin.recovery,
        vec![(id.to_owned(), op.to_owned(), "rolled_forward".to_owned())]
    );
}

#[tokio::test]
async fn interrupted_rotation_revoking_previous_still_voids_enrolments() {
    for point in ["client_rotate.config", "commit.appended"] {
        let _g = SERIAL.lock().await;
        let l = live().await;
        let id = enrolling_shop(&l).await;
        let a = json!({"realm": "shop", "label": "shop", "revoke_previous": true});
        let r = crash_during(&l, point, "client.rotate", a).await;
        rolled_forward(&r, &id, "client.rotate");
        assert_eq!(live_enrolments(&r.env, &id), 0, "{point}");
    }
}

#[tokio::test]
async fn interrupted_graceful_rotation_keeps_enrolments() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = enrolling_shop(&l).await;
    let a = json!({"realm": "shop", "label": "shop", "revoke_previous": false});
    let r = crash_during(&l, "client_rotate.config", "client.rotate", a).await;
    rolled_forward(&r, &id, "client.rotate");
    assert_eq!(live_enrolments(&r.env, &id), 2);
}

#[tokio::test]
async fn interrupted_apply_ending_enrolment_still_voids_enrolments() {
    for point in ["apply.config_written", "commit.appended"] {
        let _g = SERIAL.lock().await;
        let l = live().await;
        let id = enrolling_shop(&l).await;
        let a = args("shop", 2, with_enrolment(false), None);
        let r = crash_during(&l, point, "realm.apply", a).await;
        rolled_forward(&r, &id, "realm.apply");
        assert_eq!(live_enrolments(&r.env, &id), 0, "{point}");
    }
}

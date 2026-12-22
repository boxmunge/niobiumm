#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A write `front` makes while the admin socket holds an open intent for the same member
//! (the socket crashed mid-op): `front` writes in its own transaction, then start-up
//! recovery rolls the intent forward. The store ends each holding once (`front`'s time and
//! reason survive) and the member ends up as both writers asked. `front`'s write here
//! stages no journal lines, so the journal checks cover admin's recorded lines only.
mod common;
use common::apply::*;
use common::crash::{arm, assert_consistent, disarm, restart, SERIAL};
use common::Env;
use nbm_store::member_admin;
use nbm_store::{open_store, OpenMode};
use nbm_testkit::seed::{holdings_sql, member_sql};
use nbm_types::{RealmId, UserId};
use serde_json::{json, Value};

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";
/// The time `front`'s write carries; recovery's own lines carry the real clock.
const FRONT_NOW: i64 = 5_000;

fn db(env: &Env, id: &str) -> rusqlite::Connection {
    rusqlite::Connection::open(env.store_path(id)).unwrap()
}

fn column(env: &Env, id: &str, q: &str) -> Vec<Value> {
    let c = db(env, id);
    let mut s = c.prepare(q).unwrap();
    s.query_map([], |r| {
        Ok(match r.get_ref(0)? {
            rusqlite::types::ValueRef::Null => Value::Null,
            rusqlite::types::ValueRef::Integer(v) => json!(v),
            rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
            other => json!(format!("{other:?}")),
        })
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// Runs `member_admin` writes on `env`'s store as `front` would: its own transaction.
fn front_writes<T>(
    env: &Env,
    id: &str,
    f: impl FnOnce(&rusqlite::Transaction) -> Result<T, nbm_store::StoreError>,
) -> T {
    let realm = RealmId::parse(id).unwrap();
    let mut store = open_store(&env.store_path(id), &realm, OpenMode::Front).unwrap();
    store.write_tx(f).unwrap()
}

/// The journal events (and their `sid`) of the realm, in order.
fn journal(env: &Env, id: &str) -> Vec<(String, Option<String>)> {
    let text = std::fs::read_to_string(env.lib(&format!("journal/{id}.jsonl"))).unwrap();
    text.lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            let sid = v["subject"]["sid"].as_str().map(str::to_owned);
            (v["event"].as_str().unwrap().to_owned(), sid)
        })
        .collect()
}

/// Admin's recorded lines name each session once.
fn assert_each_session_ended_once(env: &Env, id: &str, sids: &[Value]) {
    let events = journal(env, id);
    for sid in sids {
        let n = events
            .iter()
            .filter(|(e, s)| e == "session.ended" && s.as_deref() == sid.as_str())
            .count();
        assert_eq!(n, 1, "session.ended for {sid} in {events:?}");
    }
}

const LIVE_SIDS: &str =
    "SELECT public_sid FROM sessions WHERE user_id = '01jf1000000000000000000001' \
     AND ended_at IS NULL ORDER BY public_sid";

/// A shop holding U (two passkeys, live sessions, families and a bound invite) and V.
async fn shop(l: &Live) -> String {
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let seed = [
        member_sql(U, "Una", false, 2, 1),
        member_sql(V, "Vic", false, 1, 2),
        holdings_sql(U, V),
    ]
    .concat();
    db(&l.env, &id).execute_batch(&seed).unwrap();
    id
}

#[tokio::test]
async fn front_disable_while_a_disable_intent_is_open() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let sids = column(&l.env, &id, LIVE_SIDS);
    assert_eq!(sids.len(), 2);
    let copy = Env::new();
    let fired = arm("commit.intent_written", &l.env, &copy);
    let reply = l
        .admin
        .call("member.disable", json!({"realm": "shop", "user_id": U}))
        .await;
    disarm();
    ok("member.disable", &reply);
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    // The crashed copy holds the intent and none of the op's changes.
    assert_eq!(column(&copy, &id, LIVE_SIDS), sids);

    let user = UserId::parse(U).unwrap();
    let d = front_writes(&copy, &id, |tx| member_admin::disable(tx, &user, FRONT_NOW)).unwrap();
    assert!(d.changed);
    assert_eq!(d.ended.sids.len(), 2);

    let r = restart(copy).await;
    assert_eq!(
        r.admin.recovery,
        vec![(id.clone(), "member.disable".into(), "rolled_forward".into())]
    );
    assert_consistent(&r.env, &id);
    // The member is disabled; nothing live is left, and every ending kept front's time.
    assert_eq!(
        column(
            &r.env,
            &id,
            "SELECT state FROM users WHERE user_id = '01jf1000000000000000000001'"
        ),
        vec![json!("disabled")]
    );
    assert!(column(&r.env, &id, LIVE_SIDS).is_empty());
    let ended = column(
        &r.env,
        &id,
        &format!(
            "SELECT ended_at || '/' || end_reason FROM sessions WHERE public_sid IN ({}) \
             ORDER BY public_sid",
            sids.iter()
                .map(|s| format!("'{}'", s.as_str().unwrap()))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    assert_eq!(ended.len(), 2);
    assert!(
        ended.iter().all(|e| e == &json!("5000/user_disabled")),
        "{ended:?}"
    );
    assert_each_session_ended_once(&r.env, &id, &sids);
}

#[tokio::test]
async fn front_grants_admin_while_a_reinvite_intent_is_open() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let sids = column(&l.env, &id, LIVE_SIDS);
    let copy = Env::new();
    let fired = arm("commit.intent_written", &l.env, &copy);
    let reply = l
        .admin
        .call(
            "member.reinvite",
            json!({"realm": "shop", "user_id": U, "ttl_seconds": 3600}),
        )
        .await;
    disarm();
    ok("member.reinvite", &reply);
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));

    // Front grants the admin flag to the member the socket is about to reinvite (granting
    // is never refused).
    let user = UserId::parse(U).unwrap();
    let changed = front_writes(&copy, &id, |tx| {
        member_admin::set_realm_admin(tx, &user, true, FRONT_NOW)
    })
    .unwrap();
    assert!(changed);

    let r = restart(copy).await;
    assert_eq!(
        r.admin.recovery,
        vec![(
            id.clone(),
            "member.reinvite".into(),
            "rolled_forward".into()
        )]
    );
    assert_consistent(&r.env, &id);
    // Both writes stand: the flag front set, and the reinvite's effects.
    assert_eq!(
        column(
            &r.env,
            &id,
            "SELECT realm_admin FROM users WHERE user_id = '01jf1000000000000000000001'"
        ),
        vec![json!(1)]
    );
    assert!(column(
        &r.env,
        &id,
        "SELECT 1 FROM credentials WHERE user_id = '01jf1000000000000000000001'"
    )
    .is_empty());
    assert!(column(&r.env, &id, LIVE_SIDS).is_empty());
    assert_eq!(
        column(&r.env, &id, "SELECT COUNT(*) FROM invites WHERE for_user_id = '01jf1000000000000000000001' AND consumed_at IS NULL AND voided_at IS NULL"),
        vec![json!(1)]
    );
    assert_each_session_ended_once(&r.env, &id, &sids);
}

const PENDING_BOUND: &str =
    "SELECT invite_id FROM invites WHERE for_user_id = '01jf1000000000000000000001' \
     AND consumed_at IS NULL AND voided_at IS NULL";

#[tokio::test]
async fn front_disable_while_a_reinvite_intent_is_open_leaves_no_pending_invite() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop(&l).await;
    let copy = Env::new();
    let fired = arm("commit.intent_written", &l.env, &copy);
    let reply = l
        .admin
        .call(
            "member.reinvite",
            json!({"realm": "shop", "user_id": U, "ttl_seconds": 3600}),
        )
        .await;
    disarm();
    let invite_id = ok("member.reinvite", &reply)["invite_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));

    let user = UserId::parse(U).unwrap();
    front_writes(&copy, &id, |tx| member_admin::disable(tx, &user, FRONT_NOW)).unwrap();

    let r = restart(copy).await;
    assert_eq!(
        r.admin.recovery,
        vec![(
            id.clone(),
            "member.reinvite".into(),
            "rolled_forward".into()
        )]
    );
    assert_consistent(&r.env, &id);
    // The reinvite's invite was inserted, then voided by the sweep because the member is
    // disabled: nothing pending, and the void is a journaled line.
    assert!(column(&r.env, &id, PENDING_BOUND).is_empty());
    let text = std::fs::read_to_string(r.env.lib(&format!("journal/{id}.jsonl"))).unwrap();
    let voided: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["event"] == "invite.voided" && v["subject"]["invite_id"] == json!(invite_id))
        .collect();
    assert_eq!(voided.len(), 1, "{text}");
}

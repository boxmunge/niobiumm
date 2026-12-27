#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! What a `realm.apply` changes in the store beyond the configuration: existing sessions
//! follow a shortened lifetime, and a newly created role starts with no holders.
mod common;
use common::apply::*;
use serde_json::json;

const USER: &str = "01jf0000000000000000000005";

fn seed_session(l: &Live, realm_id: &str, created: i64, seen: i64) {
    let c = rusqlite::Connection::open(l.env.store_path(realm_id)).unwrap();
    c.execute_batch(&format!(
        "INSERT INTO users VALUES ('{USER}', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
         INSERT INTO sessions (session_hash, public_sid, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at, auth_time, amr)
         VALUES (zeroblob(32), '01jf0000000000000000000006', '{USER}', {created}, {seen}, {seen} + 2592000, {created} + 7776000, {created}, '[]');"
    ))
    .unwrap();
}

fn expiries(l: &Live, realm_id: &str) -> (i64, i64) {
    let c = rusqlite::Connection::open(l.env.store_path(realm_id)).unwrap();
    c.query_row(
        "SELECT idle_expires_at, absolute_expires_at FROM sessions",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

#[tokio::test]
async fn a_shortened_session_lifetime_applies_to_existing_sessions() {
    let l = live().await;
    let r = l.create_shop().await;
    let realm_id = r["realm_id"].as_str().unwrap().to_owned();
    seed_session(&l, &realm_id, 1_000, 2_000);
    let mut spec = shop_spec();
    spec["session"] = json!({"idle_seconds": 3_600, "absolute_seconds": 86_400});
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    assert_eq!(expiries(&l, &realm_id), (2_000 + 3_600, 1_000 + 86_400));
    // A longer lifetime never extends what exists.
    let mut spec = shop_spec();
    spec["session"] = json!({"idle_seconds": 604_800, "absolute_seconds": 2_592_000});
    ok("realm.apply", &l.apply(args("shop", 2, spec, None)).await);
    assert_eq!(expiries(&l, &realm_id), (2_000 + 3_600, 1_000 + 86_400));
}

#[tokio::test]
async fn a_created_role_starts_with_no_holders() {
    let l = live().await;
    let r = l.create_shop().await;
    let realm_id = r["realm_id"].as_str().unwrap().to_owned();
    let c = rusqlite::Connection::open(l.env.store_path(&realm_id)).unwrap();
    c.execute_batch(&format!(
        "INSERT INTO users VALUES ('{USER}', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
         INSERT INTO user_roles VALUES ('{USER}', 'editor'), ('{USER}', 'member');"
    ))
    .unwrap();
    drop(c);
    let mut spec = shop_spec();
    spec["roles"] = json!(["admin", "member", "editor"]);
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    let c = rusqlite::Connection::open(l.env.store_path(&realm_id)).unwrap();
    let held: String = c
        .query_row("SELECT group_concat(role) FROM user_roles", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(held, "member");
}

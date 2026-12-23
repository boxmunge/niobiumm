#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! What a client keeps when its owner rotates, narrows or ends it: outstanding enrolments,
//! secrets and refresh families (contract §6.5, §6.10).
mod common;
use common::apply::*;
use serde_json::{json, Value};

impl Live {
    fn cfg(&self, realm_id: &str) -> Value {
        let p = self.env.lib(&format!("config/{realm_id}.json"));
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    fn exec(&self, realm_id: &str, sql: &str) {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    fn n(&self, realm_id: &str, sql: &str) -> i64 {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }
}

fn with_enrolment(on: bool) -> Value {
    let mut s = shop_spec();
    if on {
        s["clients"][0]["enrolment"] = json!({"roles": ["member"]});
    }
    s
}

/// Two outstanding enrolments of `client` (one with a ceremony) and one already consumed.
fn seed_enrolments(l: &Live, id: &str, client: &str) {
    let row = |n: u8, consumed: &str| {
        format!(
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, \
             created_at, expires_at, consumed_at, client_id) VALUES \
             ('inv_01jf00000000000000000000{n:02}', randomblob(32), '[\"member\"]', 0, '{client}', \
             1, 99999999999, {consumed}, '{client}');"
        )
    };
    l.exec(
        id,
        &format!(
            "{}{}{}INSERT INTO ceremonies VALUES (randomblob(32), 'register_invite', \
             randomblob(32), randomblob(32), NULL, 'inv_01jf0000000000000000000001', x'00', \
             99999999999);",
            row(1, "NULL"),
            row(2, "NULL"),
            row(3, "5")
        ),
    );
}

fn live_enrolments(l: &Live, id: &str) -> i64 {
    l.n(
        id,
        "SELECT COUNT(*) FROM invites WHERE client_id IS NOT NULL AND consumed_at IS NULL \
         AND voided_at IS NULL",
    )
}

async fn enrolling_shop(l: &Live) -> (String, String) {
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let cid = r["secret"]["client_id"].as_str().unwrap().to_owned();
    ok(
        "realm.apply",
        &l.apply(args("shop", 1, with_enrolment(true), None)).await,
    );
    seed_enrolments(l, &id, &cid);
    (id, cid)
}

#[tokio::test]
async fn rotate_revoking_previous_voids_outstanding_enrolments() {
    let l = live().await;
    let (id, _) = enrolling_shop(&l).await;
    let rotate =
        |previous: bool| json!({"realm": "shop", "label": "shop", "revoke_previous": previous});
    ok(
        "client.rotate",
        &l.admin.call("client.rotate", rotate(false)).await,
    );
    assert_eq!(
        live_enrolments(&l, &id),
        2,
        "a graceful rotation keeps them"
    );
    ok(
        "client.rotate",
        &l.admin.call("client.rotate", rotate(true)).await,
    );
    assert_eq!(live_enrolments(&l, &id), 0);
    assert_eq!(l.n(&id, "SELECT COUNT(*) FROM ceremonies"), 0);
    assert_eq!(
        l.n(
            &id,
            "SELECT COUNT(*) FROM invites WHERE consumed_at IS NOT NULL AND voided_at IS NULL"
        ),
        1,
        "a consumed enrolment is left as it was"
    );
}

#[tokio::test]
async fn losing_enrolment_voids_outstanding_enrolments_for_good() {
    let l = live().await;
    let (id, _) = enrolling_shop(&l).await;
    ok(
        "realm.apply",
        &l.apply(args("shop", 2, with_enrolment(false), None)).await,
    );
    assert_eq!(live_enrolments(&l, &id), 0);
    assert_eq!(l.n(&id, "SELECT COUNT(*) FROM ceremonies"), 0);
    ok(
        "realm.apply",
        &l.apply(args("shop", 3, with_enrolment(true), None)).await,
    );
    assert_eq!(
        live_enrolments(&l, &id),
        0,
        "re-adding enrolment revives none"
    );
}

#[tokio::test]
async fn removing_a_client_voids_its_outstanding_enrolments() {
    let l = live().await;
    let (id, cid) = enrolling_shop(&l).await;
    let mut spec = with_enrolment(false);
    spec["clients"] = json!([]);
    spec["remove_clients"] = json!([cid]);
    ok("realm.apply", &l.apply(args("shop", 2, spec, None)).await);
    assert_eq!(live_enrolments(&l, &id), 0);
}

#[tokio::test]
async fn client_left_without_redirect_uris_loses_secret_and_families() {
    let l = live().await;
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let cid = r["secret"]["client_id"].as_str().unwrap().to_owned();
    l.exec(
        &id,
        &format!(
            "INSERT INTO users VALUES ('01jf0000000000000000000005', randomblob(16), 'u', 'active', 0, 1, 1);
             INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at)
             VALUES ('f1', '01jf0000000000000000000006', '{cid}', '01jf0000000000000000000005', zeroblob(32), 1, 'openid', 1, 9999999999, 9999999999);"
        ),
    );
    let mut spec = shop_spec();
    spec["clients"][0]["redirect_uris"] = json!([]);
    let out = ok(
        "realm.apply",
        &l.apply(args("shop", 1, spec.clone(), None)).await,
    );
    assert_eq!(out["revision"], 2);
    let client = l.cfg(&id)["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["label"] == "shop")
        .unwrap()
        .clone();
    for field in [
        "secret_hash",
        "prev_secret_hash",
        "prev_valid_until",
        "secret_rotated_at",
    ] {
        assert!(
            client.get(field).is_none_or(Value::is_null),
            "{field}: {client}"
        );
    }
    assert_eq!(
        l.n(
            &id,
            "SELECT COUNT(*) FROM families WHERE revoked_at IS NULL"
        ),
        0
    );
    let events: Vec<String> = l
        .journal_lines(&id)
        .iter()
        .rev()
        .take(2)
        .map(|x| x["event"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(events, ["client.secret_rotated", "realm.applied"]);
    let last = l.journal_lines(&id).last().unwrap().clone();
    assert_eq!(last["details"]["families_revoked"], 1, "{last}");
    // The same spec again changes nothing more.
    let out = ok("realm.apply", &l.apply(args("shop", 2, spec, None)).await);
    assert_eq!(out["revision"], 2);
}

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::families::*;
use nbm_testkit::seed::member_sql;
use nbm_types::{ClientId, RoleName, Ulid, UserId};

const USER: &str = "01jf1000000000000000000001";
const NOW: i64 = 5_000;
const SESSION_ABS: i64 = 9_000;

fn role(s: &str) -> RoleName {
    RoleName::parse(s).unwrap()
}

fn roles(v: &[&str]) -> Vec<RoleName> {
    v.iter().map(|s| role(s)).collect()
}

fn store() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| {
        tx.execute_batch(&member_sql(USER, "Ann", false, 1, 1))
            .unwrap();
        Ok(())
    })
    .unwrap();
    (d, s)
}

fn family(offline: bool) -> NewFamily {
    NewFamily {
        family_id: Ulid::parse("01jf2000000000000000000001").unwrap(),
        public_gid: Ulid::parse("01jf2000000000000000000002").unwrap(),
        client_id: ClientId::parse("cl_01jf0000000000000000000002").unwrap(),
        user_id: UserId::parse(USER).unwrap(),
        session_hash: [3; 32],
        credential_row: 1,
        offline,
        scope: "openid offline_access".into(),
        now: NOW,
        session_absolute: SESSION_ABS,
    }
}

fn lifetimes(s: &nbm_store::Store) -> (i64, i64, i64, i64, i64) {
    s.read_tx(|tx| {
        Ok(tx
            .query_row(
                "SELECT idle_expires_at, absolute_expires_at, credential_id, offline, \
                 (SELECT COUNT(*) FROM refresh_tokens WHERE parent_hash IS NULL AND used_at IS NULL) \
                 FROM families",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap())
    })
    .unwrap()
}

#[test]
fn first_family_offline_lifetimes() {
    let (_d, mut s) = store();
    s.write_tx(|tx| create_first(tx, &family(true), &[7; 32]))
        .unwrap();
    assert_eq!(lifetimes(&s), (NOW + 2_592_000, NOW + 7_776_000, 1, 1, 1));
    let total: i64 = s
        .read_tx(|tx| {
            Ok(tx
                .query_row("SELECT COUNT(*) FROM refresh_tokens", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();
    assert_eq!(total, 1);
}

#[test]
fn first_family_session_bound_lifetimes() {
    let (_d, mut s) = store();
    s.write_tx(|tx| create_first(tx, &family(false), &[7; 32]))
        .unwrap();
    assert_eq!(lifetimes(&s), (SESSION_ABS, SESSION_ABS, 1, 0, 1));
}

#[test]
fn token_roles_intersection_sorted() {
    let (_d, mut s) = store();
    s.write_tx(|tx| {
        tx.execute_batch(&format!(
            "INSERT INTO user_roles VALUES ('{USER}', 'b'), ('{USER}', 'a'), ('{USER}', 'gone');"
        ))
        .unwrap();
        Ok(())
    })
    .unwrap();
    let user = UserId::parse(USER).unwrap();
    let got = s
        .write_tx(|tx| token_roles(tx, &user, &roles(&["a", "b", "c"]), &roles(&["a", "b"])))
        .unwrap();
    assert_eq!(got, roles(&["a", "b"]));
}

#[test]
fn display_name_known_and_unknown() {
    let (_d, mut s) = store();
    let user = UserId::parse(USER).unwrap();
    let other = UserId::parse("01jf1000000000000000000009").unwrap();
    assert_eq!(
        s.write_tx(|tx| display_name(tx, &user)).unwrap().as_deref(),
        Some("Ann")
    );
    assert_eq!(s.write_tx(|tx| display_name(tx, &other)).unwrap(), None);
}

/// Past the limit, the families used least recently (earliest idle expiry) are removed with
/// their tokens, whatever their creation order; other clients' families are left alone.
#[test]
fn supersede_removes_least_recently_used_with_tokens() {
    let (_d, mut s) = store();
    let user = UserId::parse(USER).unwrap();
    let client = ClientId::parse("cl_01jf0000000000000000000002").unwrap();
    s.write_tx(|tx| {
        // Family i is created at i but last used so that its idle expiry is 1e6 - i: the
        // newest-created is the least recently used. Plus one of another client.
        tx.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {lim}) \
             INSERT INTO families SELECT 'f' || i, 'g' || i, \
             CASE WHEN i = {lim} THEN 'cl_01jf0000000000000000000099' \
             ELSE 'cl_01jf0000000000000000000002' END, \
             '{USER}', zeroblob(32), 1, 1, 'openid', i, 1000000 - i, 2000000, NULL, NULL FROM n; \
             INSERT INTO refresh_tokens SELECT randomblob(32), family_id, NULL, NULL, 1 \
             FROM families;",
            lim = MAX_LIVE_FAMILIES_PER_CLIENT + 3
        ))
        .unwrap();
        Ok(())
    })
    .unwrap();
    let n = s
        .write_tx(|tx| supersede_past_limit(tx, &user, &client, NOW))
        .unwrap();
    assert_eq!(n, 3);
    let gone: String = s
        .read_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT group_concat(id) FROM (SELECT 'f' || i AS id FROM \
                     (SELECT 128 AS i UNION ALL SELECT 129 UNION ALL SELECT 130) \
                     WHERE id NOT IN (SELECT family_id FROM families) ORDER BY i)",
                    [],
                    |r| r.get(0),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!(gone, "f128,f129,f130");
    let (families, orphans): (i64, i64) = s
        .read_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT (SELECT COUNT(*) FROM families), (SELECT COUNT(*) FROM refresh_tokens \
                     WHERE family_id NOT IN (SELECT family_id FROM families))",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!((families, orphans), (MAX_LIVE_FAMILIES_PER_CLIENT, 0));
}

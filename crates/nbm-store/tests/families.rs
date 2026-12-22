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

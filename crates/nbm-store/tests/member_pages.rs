//! The admin pages' bounded reads: pages of members and invites, keyed reads and counts.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod common;
use common::*;
use nbm_store::member_pages::*;
use nbm_store::members::list_members;
use nbm_store::{Store, StoreError};
use nbm_testkit::seed::member_sql;
use nbm_types::{InviteId, UserId};
use rusqlite::Transaction;

const NOW: i64 = 5_000;

fn uid(n: u32) -> UserId {
    UserId::parse(&format!("01jf1{n:021}")).unwrap()
}

fn sql_batch(tx: &Transaction, sql: &str) -> Result<(), StoreError> {
    tx.execute_batch(sql).unwrap();
    Ok(())
}

fn seeded(sql: &str) -> (tempfile_dir::Dir, Store) {
    let (dir, path) = fresh();
    let mut store = admin(&path);
    store.write_tx(|tx| sql_batch(tx, sql)).unwrap();
    (dir, store)
}

fn read<T: Send + 'static>(
    store: &mut Store,
    f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
) -> T {
    store.read_tx(f).unwrap()
}

/// Members 0..n, created in reverse id order for half of them, so the page order is by
/// `created_at` first.
fn members(n: u32) -> String {
    (0..n)
        .map(|i| {
            let name = if i % 3 == 0 {
                format!("Ann {i}")
            } else {
                format!("Bob {i}")
            };
            member_sql(&uid(i).to_string(), &name, false, 0, i64::from(n - i / 2))
        })
        .collect()
}

#[test]
fn member_pages_walk_the_full_list_in_order() {
    let (_d, mut store) = seeded(
        &(members(23)
            + &format!(
                "INSERT INTO user_roles VALUES ('{}', 'z'), ('{}', 'a');",
                uid(4),
                uid(4)
            )),
    );
    let all = read(&mut store, list_members);
    let mut walked = Vec::new();
    let mut after = None;
    loop {
        let q = MemberQuery {
            after,
            name: None,
            limit: 5,
        };
        let page = read(&mut store, move |tx| members_page(tx, &q));
        assert!(page.len() <= 5);
        let Some(last) = page.last() else { break };
        after = Some(last.user_id);
        walked.extend(page);
    }
    assert_eq!(walked, all);
    let one = read(&mut store, |tx| member_by_id(tx, &uid(4))).unwrap();
    assert_eq!(one.roles.len(), 2);
    assert_eq!(Some(&one), all.iter().find(|m| m.user_id == uid(4)));
    assert!(read(&mut store, |tx| member_by_id(tx, &uid(99))).is_none());
}

#[test]
fn member_search_matches_names_ignoring_case() {
    let (_d, mut store) = seeded(&members(30));
    let q = MemberQuery {
        after: None,
        name: Some("aNN".into()),
        limit: 100,
    };
    let page = read(&mut store, move |tx| members_page(tx, &q));
    assert_eq!(page.len(), 10);
    assert!(page.iter().all(|m| m.display_name.starts_with("Ann")));
    let q = MemberQuery {
        after: Some(page[4].user_id),
        name: Some("ann".into()),
        limit: 100,
    };
    let rest = read(&mut store, move |tx| members_page(tx, &q));
    assert_eq!(rest, page[5..]);
}

fn invite(id: u32, by: &str, created: i64, expires: i64) -> String {
    format!(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, name_hint, for_user_id, \
         created_by, created_at, expires_at) VALUES (printf('inv_01jf7%021d', {id}), \
         randomblob(32), '[]', 0, 'Hint {id}', NULL, '{by}', {created}, {expires});\n"
    )
}

fn inv(id: u32) -> InviteId {
    InviteId::parse(&format!("inv_01jf7{id:021}")).unwrap()
}

#[test]
fn invite_pages_hold_only_pending_admin_page_invites() {
    let mut sql = String::new();
    for i in 0..12 {
        sql += &invite(i, "admin_page:x", i64::from(100 - i), NOW + 10);
    }
    sql += &invite(50, "admin_page:x", 1, NOW);
    sql += "UPDATE invites SET client_id = 'cl_01jf0000000000000000000002' \
            WHERE invite_id = printf('inv_01jf7%021d', 3);";
    let (_d, mut store) = seeded(&sql);
    let first = read(&mut store, |tx| pending_invites_page(tx, NOW, None, 5));
    let ids: Vec<_> = first.iter().map(|i| i.invite_id).collect();
    assert_eq!(ids, [inv(11), inv(10), inv(9), inv(8), inv(7)]);
    assert_eq!(first[0].name_hint.as_deref(), Some("Hint 11"));
    let rest = read(&mut store, |tx| {
        pending_invites_page(tx, NOW, Some(&inv(7)), 50)
    });
    let ids: Vec<_> = rest.iter().map(|i| i.invite_id).collect();
    assert_eq!(ids, [inv(6), inv(5), inv(4), inv(2), inv(1), inv(0)]);
    assert!(read(&mut store, |tx| pending_invite(tx, NOW, &inv(50))).is_none());
    assert!(read(&mut store, |tx| pending_invite(tx, NOW, &inv(3))).is_none());
    assert!(read(&mut store, |tx| pending_invite(tx, NOW, &inv(2))).is_some());
}

#[test]
fn pending_counts_and_recent_counts() {
    let mut sql = String::new();
    for i in 0..4 {
        sql += &invite(i, "admin_page:a", 10, NOW + 10);
    }
    sql += &invite(10, "admin_page:b", 4_990, NOW + 10);
    sql += &invite(11, "socket", 4_995, NOW + 10);
    sql += &invite(12, "admin_page:a", 4_999, NOW);
    let (_d, mut store) = seeded(&sql);
    let counts = read(&mut store, |tx| {
        pending_page_invite_counts(tx, NOW, "admin_page:a")
    });
    assert_eq!(counts, (5, 4));
    let recent = read(&mut store, |tx| {
        invites_created_since(tx, "admin_page:a", 4_000)
    });
    assert_eq!(recent, (1, Some(4_999)));
    let recent = read(&mut store, |tx| {
        invites_created_since(tx, "admin_page:b", 4_991)
    });
    assert_eq!(recent, (0, None));
}

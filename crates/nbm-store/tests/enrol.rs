#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::enrol::*;
use nbm_store::members::{insert_invite, NewInvite};
use nbm_testkit::seed::member_sql;
use nbm_types::{InviteId, RoleName, UserId};

const A: &str = "01jf1000000000000000000001";
const INV: &str = "inv_01jf7700000000000000000011";

fn uid(s: &str) -> UserId {
    UserId::parse(s).unwrap()
}

fn role(s: &str) -> RoleName {
    RoleName::parse(s).unwrap()
}

fn store() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| {
        tx.execute_batch(&member_sql(A, "Ann", false, 0, 1))
            .unwrap();
        insert_invite(
            tx,
            &NewInvite {
                invite_id: InviteId::parse(INV).unwrap(),
                token_hash: [9; 32],
                roles: vec![role("editor"), role("viewer")],
                realm_admin: true,
                name_hint: Some("Cy".into()),
                for_user_id: Some(uid(A)),
                created_by: "admin".into(),
                created_at: 10,
                expires_at: 100,
            },
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    (d, s)
}

#[test]
fn live_invite_reads_fields() {
    let (_d, s) = store();
    let i = s
        .read_tx(|tx| live_invite(tx, &[9; 32], 50))
        .unwrap()
        .unwrap();
    assert_eq!(i.invite_id, InviteId::parse(INV).unwrap());
    assert_eq!(i.for_user_id, Some(uid(A)));
    assert_eq!(i.name_hint.as_deref(), Some("Cy"));
    assert_eq!(i.roles, vec![role("editor"), role("viewer")]);
    assert!(i.realm_admin);
    assert!(s
        .read_tx(|tx| live_invite(tx, &[9; 32], 100))
        .unwrap()
        .is_none());
    assert!(s
        .read_tx(|tx| live_invite(tx, &[8; 32], 50))
        .unwrap()
        .is_none());
}

#[test]
fn consume_once() {
    let (_d, mut s) = store();
    let id = InviteId::parse(INV).unwrap();
    let first = s.write_tx(|tx| consume(tx, &id, &uid(A), 50)).unwrap();
    assert_eq!(first.unwrap().invite_id, id);
    assert!(s
        .write_tx(|tx| consume(tx, &id, &uid(A), 51))
        .unwrap()
        .is_none());
    assert!(s
        .read_tx(|tx| live_invite(tx, &[9; 32], 51))
        .unwrap()
        .is_none());
}

#[test]
fn consume_expired_or_voided_is_none() {
    let (_d, mut s) = store();
    let id = InviteId::parse(INV).unwrap();
    assert!(s
        .write_tx(|tx| consume(tx, &id, &uid(A), 100))
        .unwrap()
        .is_none());
    s.write_tx(|tx| nbm_store::members::void_invite(tx, &id, 60))
        .unwrap();
    assert!(s
        .write_tx(|tx| consume(tx, &id, &uid(A), 61))
        .unwrap()
        .is_none());
    assert!(s
        .read_tx(|tx| live_invite(tx, &[9; 32], 61))
        .unwrap()
        .is_none());
}

/// An invite made on the admin page is used only while its maker is still an active realm
/// admin when the consuming transaction runs, whatever `now` the finish carries.
#[test]
fn page_invite_needs_its_maker_to_still_be_an_admin_when_consumed() {
    const B: &str = "01jf1000000000000000000002";
    let (_d, mut s) = store();
    let page = |n: u8| InviteId::parse(&format!("inv_01jf77000000000000000000{n:02}")).unwrap();
    s.write_tx(|tx| {
        tx.execute_batch(&member_sql(B, "Bea", true, 0, 1)).unwrap();
        for n in 1..=3 {
            insert_invite(
                tx,
                &NewInvite {
                    invite_id: page(n),
                    token_hash: [n; 32],
                    roles: vec![],
                    realm_admin: true,
                    name_hint: None,
                    for_user_id: None,
                    created_by: format!("admin_page:{B}"),
                    created_at: 10,
                    expires_at: 100,
                },
            )
            .unwrap();
        }
        Ok(())
    })
    .unwrap();
    let consume_at = |s: &mut nbm_store::Store, n: u8| {
        s.write_tx(|tx| consume(tx, &page(n), &uid(A), 50)).unwrap()
    };
    assert!(consume_at(&mut s, 1).is_some());
    s.write_tx(|tx| {
        tx.execute(
            &format!("UPDATE users SET realm_admin = 0 WHERE user_id = '{B}'"),
            [],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(consume_at(&mut s, 2).is_none());
    s.write_tx(|tx| {
        tx.execute(
            &format!("UPDATE users SET realm_admin = 1, state = 'disabled' WHERE user_id = '{B}'"),
            [],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(consume_at(&mut s, 3).is_none());
    // An invite not made on the page (INV, made by the owner) is not tied to a member.
    assert!(s
        .write_tx(|tx| consume(tx, &InviteId::parse(INV).unwrap(), &uid(A), 50))
        .unwrap()
        .is_some());
}

#[test]
fn user_handle_create_and_rename() {
    let (_d, mut s) = store();
    let b = uid("01jf1000000000000000000002");
    assert_eq!(s.read_tx(|tx| user_handle(tx, &b)).unwrap(), None);
    s.write_tx(|tx| create_user(tx, &b, &[3; 16], "Bob", 70))
        .unwrap();
    assert_eq!(s.read_tx(|tx| user_handle(tx, &b)).unwrap(), Some([3; 16]));
    s.write_tx(|tx| set_display_name(tx, &b, "Robert", 80))
        .unwrap();
    let f = s
        .read_tx(|tx| nbm_store::members::user_facts(tx, &b))
        .unwrap()
        .unwrap();
    assert_eq!(f.display_name, "Robert");
    let missing = uid("01jf1000000000000000000009");
    let err = s
        .write_tx(|tx| set_display_name(tx, &missing, "x", 80))
        .unwrap_err();
    assert!(matches!(err, nbm_store::StoreError::Tampered(_)));
}

#[test]
fn grant_is_additive_and_reports_changes() {
    let (_d, mut s) = store();
    let a = uid(A);
    let roles = [role("editor"), role("viewer")];
    let g = s
        .write_tx(|tx| grant(tx, &a, &roles[..1], false, 90))
        .unwrap();
    assert_eq!(g.roles_added, vec![role("editor")]);
    assert!(!g.admin_granted);
    let g = s.write_tx(|tx| grant(tx, &a, &roles, true, 91)).unwrap();
    assert_eq!(g.roles_added, vec![role("viewer")]);
    assert!(g.admin_granted);
    let g = s.write_tx(|tx| grant(tx, &a, &roles, true, 92)).unwrap();
    assert!(g.roles_added.is_empty());
    assert!(!g.admin_granted);
    let stamp = |s: &mut nbm_store::Store| -> i64 {
        s.read_tx(|tx| {
            Ok(tx
                .query_row("SELECT updated_at FROM users", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap()
    };
    assert_eq!(stamp(&mut s), 91);
    // Never revoked.
    s.write_tx(|tx| grant(tx, &a, &[], false, 93)).unwrap();
    let f = s
        .read_tx(|tx| nbm_store::members::user_facts(tx, &a))
        .unwrap()
        .unwrap();
    assert!(f.realm_admin);
}

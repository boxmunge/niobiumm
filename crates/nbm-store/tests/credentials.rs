#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::credentials::*;
use nbm_store::members::UserState;
use nbm_testkit::seed::member_sql;
use nbm_types::UserId;

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";

fn uid(s: &str) -> UserId {
    UserId::parse(s).unwrap()
}

fn store() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| {
        tx.execute_batch(
            &[
                member_sql(A, "Ann", false, 0, 1),
                member_sql(B, "Bob", false, 0, 2),
            ]
            .concat(),
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    (d, s)
}

fn newc(user: &str, id: &[u8], name: &str, now: i64) -> NewCredential {
    NewCredential {
        user_id: uid(user),
        credential_id: id.to_vec(),
        passkey: vec![1, 2, 3],
        name: name.into(),
        backup_eligible: true,
        backup_state: false,
        now,
    }
}

#[test]
fn duplicate_credential_id_returns_none() {
    let (_d, mut s) = store();
    let first = s
        .write_tx(|tx| insert(tx, &newc(A, b"cid", "k", 10)))
        .unwrap();
    assert!(first.is_some());
    let again = s
        .write_tx(|tx| insert(tx, &newc(B, b"cid", "k", 11)))
        .unwrap();
    assert_eq!(again, None);
}

#[test]
fn user_by_handle_is_realm_local() {
    let (_d, mut s) = store();
    let handle: [u8; 16] = s
        .write_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT user_handle FROM users WHERE user_id = ?1",
                    [A],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .unwrap())
        })
        .unwrap()
        .try_into()
        .unwrap();
    let got = s.read_tx(|tx| user_by_handle(tx, &handle)).unwrap();
    assert_eq!(got, Some((uid(A), UserState::Active)));
    let (_d2, mut other) = store();
    other
        .write_tx(|tx| {
            tx.execute("UPDATE users SET user_handle = randomblob(16)", [])
                .unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(
        other.read_tx(|tx| user_by_handle(tx, &handle)).unwrap(),
        None
    );
}

#[test]
fn for_user_record_use_and_flag() {
    let (_d, mut s) = store();
    let row = s
        .write_tx(|tx| insert(tx, &newc(A, b"cid", "k", 10)))
        .unwrap()
        .unwrap();
    assert!(s
        .read_tx(|tx| for_user(tx, &uid(B), b"cid"))
        .unwrap()
        .is_none());
    let st = s
        .read_tx(|tx| for_user(tx, &uid(A), b"cid"))
        .unwrap()
        .unwrap();
    assert_eq!(
        (st.row, st.passkey.clone(), st.backup_eligible),
        (row, vec![1, 2, 3], true)
    );
    s.write_tx(|tx| record_use(tx, row, &[9, 9], 7, true, 50))
        .unwrap();
    s.write_tx(|tx| flag_regression(tx, row)).unwrap();
    let v = s.read_tx(|tx| list(tx, &uid(A))).unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].last_used_at, v[0].flagged), (Some(50), true));
    let (pk, counter, bs): (Vec<u8>, i64, i64) = s
        .read_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT passkey, counter, backup_state FROM credentials WHERE id = ?1",
                    [row],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!((pk, counter, bs), (vec![9, 9], 7, 1));
}

#[test]
fn list_orders_by_created_then_row() {
    let (_d, mut s) = store();
    let r1 = s
        .write_tx(|tx| insert(tx, &newc(A, b"a", "late", 20)))
        .unwrap()
        .unwrap();
    let r2 = s
        .write_tx(|tx| insert(tx, &newc(A, b"b", "early", 10)))
        .unwrap()
        .unwrap();
    let r3 = s
        .write_tx(|tx| insert(tx, &newc(A, b"c", "early2", 10)))
        .unwrap()
        .unwrap();
    let rows: Vec<i64> = s
        .read_tx(|tx| list(tx, &uid(A)))
        .unwrap()
        .iter()
        .map(|v| v.row)
        .collect();
    assert_eq!(rows, [r2, r3, r1]);
}

#[test]
fn rename_and_delete_scoped_to_user() {
    let (_d, mut s) = store();
    let row = s
        .write_tx(|tx| insert(tx, &newc(A, b"cid", "k", 10)))
        .unwrap()
        .unwrap();
    assert_eq!(
        s.write_tx(|tx| rename(tx, &uid(B), row, "x")).unwrap(),
        Renamed::NotYours
    );
    assert_eq!(s.write_tx(|tx| delete(tx, &uid(B), row)).unwrap(), None);
    assert_eq!(
        s.write_tx(|tx| rename(tx, &uid(A), row, "new")).unwrap(),
        Renamed::Changed
    );
    assert_eq!(
        s.write_tx(|tx| rename(tx, &uid(A), row, "new")).unwrap(),
        Renamed::Unchanged
    );
    assert_eq!(s.read_tx(|tx| list(tx, &uid(A))).unwrap()[0].name, "new");
    assert_eq!(
        s.write_tx(|tx| delete(tx, &uid(A), row)).unwrap(),
        Some(b"cid".to_vec())
    );
    assert!(s.read_tx(|tx| list(tx, &uid(A))).unwrap().is_empty());
}

#[test]
fn record_use_and_flag_on_a_missing_row_fail() {
    let (_d, mut s) = store();
    let e = s
        .write_tx(|tx| record_use(tx, 99, &[1], 1, false, 5))
        .unwrap_err();
    assert!(matches!(e, nbm_store::StoreError::Tampered(_)), "{e:?}");
    let e = s.write_tx(|tx| flag_regression(tx, 99)).unwrap_err();
    assert!(matches!(e, nbm_store::StoreError::Tampered(_)), "{e:?}");
}

#[test]
fn list_rejects_a_negative_last_used_at() {
    let (_d, mut s) = store();
    let row = s
        .write_tx(|tx| insert(tx, &newc(A, b"cid", "k", 10)))
        .unwrap()
        .unwrap();
    s.write_tx(|tx| {
        tx.execute(
            "UPDATE credentials SET last_used_at = -1 WHERE id = ?1",
            [row],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    let e = s.read_tx(|tx| list(tx, &uid(A))).unwrap_err();
    assert!(matches!(e, nbm_store::StoreError::Tampered(_)), "{e:?}");
}

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::ceremonies::*;
use nbm_store::StoreError;

fn h(n: u8) -> [u8; 32] {
    [n; 32]
}

fn new(hash: u8, cookie: u8, ip: u8, kind: CeremonyKind) -> NewCeremony {
    NewCeremony {
        hash: h(hash),
        kind,
        bound_cookie_hash: h(cookie),
        ip_key_hash: h(ip),
        user_id: None,
        invite_id: None,
        state: vec![hash],
    }
}

fn add(store: &mut nbm_store::Store, c: &NewCeremony, now: i64) -> Inserted {
    store
        .write_tx(|tx| insert(tx, c, now, &Caps::DEFAULT))
        .unwrap()
}

fn rows(store: &nbm_store::Store, cookie: u8) -> Vec<u8> {
    store
        .read_tx(|tx| {
            let mut s = tx
                .prepare(
                    "SELECT state_blob FROM ceremonies WHERE bound_cookie_hash = ?1 ORDER BY rowid",
                )
                .unwrap();
            let v = s
                .query_map([h(cookie).to_vec()], |r| r.get::<_, Vec<u8>>(0))
                .unwrap()
                .map(|b| b.unwrap().first().copied().unwrap())
                .collect();
            Ok(v)
        })
        .unwrap()
}

fn store() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    (d, admin(&p))
}

/// Inserts `n` live rows on ip key `ip`, each on its own random cookie.
fn fill_ip(s: &mut nbm_store::Store, ip: u8, n: i64, expires: i64) {
    let ip_hex = format!("{ip:02x}").repeat(32);
    s.write_tx(|tx| {
        tx.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {n}) \
             INSERT INTO ceremonies SELECT randomblob(32), 'authenticate', randomblob(32), \
             x'{ip_hex}', NULL, NULL, x'00', {expires} FROM n;"
        ))
        .unwrap();
        Ok(())
    })
    .unwrap();
}

#[test]
fn live_ceremonies_per_ip_200_and_a_start_replaces_the_oldest() {
    assert_eq!(Caps::DEFAULT.per_ip, 200);
    let (_d, mut s) = store();
    for i in 0..200u8 {
        assert_eq!(
            add(&mut s, &new(i, i, 1, CeremonyKind::Authenticate), 1000),
            Inserted::Ok,
            "start {i}"
        );
    }
    assert_eq!(
        add(&mut s, &new(250, 251, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(ip_rows(&s, 1), 200);
    assert_eq!(rows(&s, 0), Vec::<u8>::new(), "the oldest was replaced");
    // Another IP key is unaffected.
    assert_eq!(
        add(&mut s, &new(251, 252, 2, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
}

#[test]
fn signed_in_starts_are_neither_counted_nor_replaced_by_the_address_cap() {
    let (_d, mut s) = store();
    fill_ip(&mut s, 1, Caps::DEFAULT.per_ip, 1300);
    for (i, kind) in [CeremonyKind::Reauthenticate, CeremonyKind::RegisterAdd]
        .into_iter()
        .enumerate()
    {
        let i = u8::try_from(i).unwrap();
        assert_eq!(add(&mut s, &new(i, i, 1, kind), 1000), Inserted::Ok);
    }
    assert_eq!(ip_rows(&s, 1), Caps::DEFAULT.per_ip + 2);
    // An anonymous start replaces an anonymous row, never a member's.
    assert_eq!(
        add(&mut s, &new(9, 9, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(ip_rows(&s, 1), Caps::DEFAULT.per_ip + 2);
    assert_eq!(rows(&s, 0), [0]);
    assert_eq!(rows(&s, 1), [1]);
}

#[test]
fn realm_cap_refuses_and_expired_rows_do_not_count() {
    let (_d, mut s) = store();
    // IP cap: filled over distinct cookies, the next start replaces one.
    fill_ip(&mut s, 1, Caps::DEFAULT.per_ip, 1300);
    assert_eq!(
        add(&mut s, &new(50, 150, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(ip_rows(&s, 1), Caps::DEFAULT.per_ip);
    // Expired rows do not count.
    assert_eq!(
        add(&mut s, &new(51, 151, 1, CeremonyKind::Authenticate), 1300),
        Inserted::Ok
    );
    // The per-realm cap refuses.
    let (_d3, mut s3) = store();
    s3.write_tx(|tx| {
        tx.execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000) \
             INSERT INTO ceremonies SELECT randomblob(32), 'authenticate', randomblob(32), \
             randomblob(32), NULL, NULL, x'00', 2000 FROM n;",
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    // An address holding its fair share is refused at the realm cap.
    fill_ip(&mut s3, 1, FAIR_SHARE, 2000);
    assert!(matches!(
        add(&mut s3, &new(1, 1, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Capped {
            retry_after: 1000,
            limit: "ceremonies_per_realm"
        }
    ));
    assert_eq!(
        add(&mut s3, &new(1, 1, 1, CeremonyKind::Authenticate), 2000),
        Inserted::Ok
    );
}

fn all_rows(s: &nbm_store::Store) -> i64 {
    s.read_tx(|tx| {
        Ok(tx
            .query_row("SELECT COUNT(*) FROM ceremonies", [], |r| r.get(0))
            .unwrap())
    })
    .unwrap()
}

#[test]
fn full_realm_still_starts_for_an_address_holding_few_and_for_members() {
    let (_d, mut s) = store();
    // The realm is full of ceremonies spread over many addresses.
    fill_ip(&mut s, 9, 100, 1100);
    s.write_tx(|tx| {
        tx.execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 19900) \
             INSERT INTO ceremonies SELECT randomblob(32), 'authenticate', randomblob(32), \
             randomblob(32), NULL, NULL, x'00', 1200 FROM n;",
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    // A new address starts, replacing the realm's oldest ceremony; the realm stays at its cap.
    assert_eq!(
        add(&mut s, &new(1, 1, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(all_rows(&s), Caps::DEFAULT.per_realm);
    assert_eq!(ip_rows(&s, 9), 99, "the oldest ceremony was replaced");
    // An address at its fair share is refused...
    fill_ip(&mut s, 2, FAIR_SHARE, 1200);
    assert!(matches!(
        add(&mut s, &new(2, 2, 2, CeremonyKind::Authenticate), 1000),
        Inserted::Capped {
            limit: "ceremonies_per_realm",
            ..
        }
    ));
    // ...but a signed-in member's start from it is not.
    assert_eq!(
        add(&mut s, &new(3, 3, 2, CeremonyKind::Reauthenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(all_rows(&s), Caps::DEFAULT.per_realm + FAIR_SHARE);
}

#[test]
fn fourth_start_on_one_cookie_evicts_the_oldest() {
    let (_d, mut s) = store();
    for i in 1..=4u8 {
        let now = 1000 + i64::from(i);
        assert_eq!(
            add(&mut s, &new(i, 9, 20 + i, CeremonyKind::Authenticate), now),
            Inserted::Ok
        );
    }
    assert_eq!(rows(&s, 9), [2, 3, 4]);
    let t = s
        .write_tx(|tx| take(tx, &h(4), &h(9), CeremonyKind::Authenticate, 1005, None))
        .unwrap();
    assert!(matches!(t, Taken::Live(_)));
    let t = s
        .write_tx(|tx| take(tx, &h(1), &h(9), CeremonyKind::Authenticate, 1005, None))
        .unwrap();
    assert!(matches!(t, Taken::Missing));
}

#[test]
fn eviction_ties_go_to_rowid_and_other_cookies_are_untouched() {
    let (_d, mut s) = store();
    for i in 1..=3u8 {
        add(&mut s, &new(i, 9, 20 + i, CeremonyKind::Authenticate), 1000);
    }
    add(&mut s, &new(30, 8, 40, CeremonyKind::Authenticate), 1000);
    add(&mut s, &new(4, 9, 24, CeremonyKind::Authenticate), 1000);
    assert_eq!(rows(&s, 9), [2, 3, 4]);
    assert_eq!(rows(&s, 8), [30]);
}

fn ip_rows(s: &nbm_store::Store, ip: u8) -> i64 {
    s.read_tx(|tx| {
        Ok(tx
            .query_row(
                "SELECT COUNT(*) FROM ceremonies WHERE ip_key_hash = ?1",
                [h(ip).to_vec()],
                |r| r.get(0),
            )
            .unwrap())
    })
    .unwrap()
}

#[test]
fn eviction_of_a_row_on_the_full_ip_frees_its_slot() {
    let (_d, mut s) = store();
    for i in 0..3u8 {
        add(&mut s, &new(i, 9, 1, CeremonyKind::Authenticate), 1000);
    }
    fill_ip(&mut s, 1, Caps::DEFAULT.per_ip - 3, 1300);
    assert_eq!(ip_rows(&s, 1), Caps::DEFAULT.per_ip);
    assert_eq!(
        add(&mut s, &new(99, 9, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(ip_rows(&s, 1), Caps::DEFAULT.per_ip);
    assert_eq!(rows(&s, 9), [1, 2, 99]);
}

#[test]
fn a_full_address_replaces_its_own_oldest_when_the_cookie_row_is_elsewhere() {
    let (_d, mut s) = store();
    for i in 0..3u8 {
        add(&mut s, &new(i, 9, 2, CeremonyKind::Authenticate), 1000);
    }
    fill_ip(&mut s, 1, Caps::DEFAULT.per_ip, 1300);
    assert_eq!(
        add(&mut s, &new(99, 9, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(rows(&s, 9), [1, 2, 99]);
    assert_eq!(ip_rows(&s, 1), Caps::DEFAULT.per_ip);
}

#[test]
fn a_full_address_replaces_its_soonest_to_expire() {
    let (_d, mut s) = store();
    add(&mut s, &new(1, 1, 1, CeremonyKind::Authenticate), 1000);
    fill_ip(&mut s, 1, Caps::DEFAULT.per_ip - 1, 1400);
    assert_eq!(
        add(&mut s, &new(50, 50, 1, CeremonyKind::Authenticate), 1100),
        Inserted::Ok
    );
    assert_eq!(rows(&s, 1), Vec::<u8>::new());
    assert_eq!(rows(&s, 50), [50]);
}

#[test]
fn state_over_2048_refused() {
    let (_d, mut s) = store();
    let mut c = new(1, 1, 1, CeremonyKind::Authenticate);
    c.state = vec![0; STATE_MAX + 1];
    let e = s
        .write_tx(|tx| insert(tx, &c, 1000, &Caps::DEFAULT))
        .unwrap_err();
    match e {
        StoreError::Refused(t) => assert_eq!(t.field.as_deref(), Some("state")),
        other => panic!("{other:?}"),
    }
    c.state = vec![0; STATE_MAX];
    assert_eq!(add(&mut s, &c, 1000), Inserted::Ok);
}

#[test]
fn take_requires_bound_cookie_and_kind() {
    let (_d, mut s) = store();
    add(&mut s, &new(1, 2, 3, CeremonyKind::RegisterAdd), 1000);
    let t = |s: &mut nbm_store::Store, cookie: u8, kind| {
        s.write_tx(|tx| take(tx, &h(1), &h(cookie), kind, 1001, None))
            .unwrap()
    };
    assert!(matches!(
        t(&mut s, 9, CeremonyKind::RegisterAdd),
        Taken::Missing
    ));
    assert!(matches!(
        t(&mut s, 2, CeremonyKind::Authenticate),
        Taken::Missing
    ));
    assert_eq!(rows(&s, 2), [1]);
    match t(&mut s, 2, CeremonyKind::RegisterAdd) {
        Taken::Live(r) => assert_eq!((r.state, r.user_id, r.invite_id), (vec![1], None, None)),
        other => panic!("{other:?}"),
    }
    assert!(rows(&s, 2).is_empty());
}

#[test]
fn take_returns_ids() {
    let (_d, mut s) = store();
    let mut c = new(1, 2, 3, CeremonyKind::RegisterInvite);
    c.user_id = Some(nbm_types::UserId::parse("01jf1000000000000000000001").unwrap());
    c.invite_id = Some(nbm_types::InviteId::parse("inv_01jf1000000000000000000002").unwrap());
    add(&mut s, &c, 1000);
    match s
        .write_tx(|tx| take(tx, &h(1), &h(2), CeremonyKind::RegisterInvite, 1001, None))
        .unwrap()
    {
        Taken::Live(r) => assert_eq!((r.user_id, r.invite_id), (c.user_id, c.invite_id)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn take_expired_or_pre_epoch_deletes_and_reports_expired() {
    let (_d, mut s) = store();
    add(&mut s, &new(1, 2, 3, CeremonyKind::Authenticate), 1000);
    let t = s
        .write_tx(|tx| take(tx, &h(1), &h(2), CeremonyKind::Authenticate, 1300, None))
        .unwrap();
    assert!(matches!(t, Taken::Expired));
    assert!(rows(&s, 2).is_empty());
    // Started at 1000 (expires 1300); an epoch of 1001 makes it pre-restore.
    add(&mut s, &new(1, 2, 3, CeremonyKind::Authenticate), 1000);
    let t = s
        .write_tx(|tx| {
            take(
                tx,
                &h(1),
                &h(2),
                CeremonyKind::Authenticate,
                1100,
                Some(1001),
            )
        })
        .unwrap();
    assert!(matches!(t, Taken::Expired));
    assert!(rows(&s, 2).is_empty());
    // At the epoch exactly it is live.
    add(&mut s, &new(1, 2, 3, CeremonyKind::Authenticate), 1000);
    let t = s
        .write_tx(|tx| {
            take(
                tx,
                &h(1),
                &h(2),
                CeremonyKind::Authenticate,
                1100,
                Some(1000),
            )
        })
        .unwrap();
    assert!(matches!(t, Taken::Live(_)));
}

fn add_with(store: &mut nbm_store::Store, c: &NewCeremony, now: i64, caps: &Caps) -> Inserted {
    store.write_tx(|tx| insert(tx, c, now, caps)).unwrap()
}

#[test]
fn raised_ip_cap_admits_more_and_per_cookie_stays_3() {
    let (_d, mut s) = store();
    let caps = Caps {
        per_ip: 250,
        ..Caps::DEFAULT
    };
    fill_ip(&mut s, 1, 200, 1300);
    assert_eq!(
        add(&mut s, &new(1, 1, 1, CeremonyKind::Authenticate), 1000),
        Inserted::Ok
    );
    assert_eq!(ip_rows(&s, 1), 200);
    assert_eq!(
        add_with(
            &mut s,
            &new(200, 200, 1, CeremonyKind::Authenticate),
            1000,
            &caps
        ),
        Inserted::Ok
    );
    assert_eq!(ip_rows(&s, 1), 201);
    // The per-cookie cap is not a setting: the oldest of a cookie's 3 is evicted.
    for i in 2..6u8 {
        add_with(
            &mut s,
            &new(i, 9, 2, CeremonyKind::Authenticate),
            1000,
            &caps,
        );
    }
    assert_eq!(rows(&s, 9), [3, 4, 5]);
}

#[test]
fn caps_follow_the_effective_limits() {
    let e = nbm_store::limits::Limits {
        ceremonies_per_ip: Some(1_000),
        ..Default::default()
    }
    .effective();
    assert_eq!(
        Caps::from(&e),
        Caps {
            per_ip: 1_000,
            ..Caps::DEFAULT
        }
    );
}

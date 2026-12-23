#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::gate::*;
use nbm_store::sessions::{self, amr_for, EndReason, EndScope, NewSession};
use nbm_testkit::seed::member_sql;
use nbm_types::{Host, RoleName, Ulid, UserId};

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";
const SITE: &str = "site.example.com";
const STAGING: &str = "staging.site.example.com";
const T0: i64 = 1_000;

fn uid(s: &str) -> UserId {
    UserId::parse(s).unwrap()
}

fn host(s: &str) -> Host {
    Host::parse(s).unwrap()
}

fn role(s: &str) -> RoleName {
    RoleName::parse(s).unwrap()
}

/// Ann (credential row 1, roles `ops` and `member`) and Bob (credential row 2, no roles).
/// Ann holds session 0x01 (created at `T0`, idle 100, absolute 1000).
fn store() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| {
        tx.execute_batch(
            &[
                member_sql(A, "Ann", false, 1, 1),
                member_sql(B, "Bob", false, 1, 2),
                format!(
                    "INSERT INTO user_roles VALUES ('{A}', 'ops');\n\
                     INSERT INTO user_roles VALUES ('{A}', 'member');\n"
                ),
            ]
            .concat(),
        )
        .unwrap();
        sessions::create(
            tx,
            &NewSession {
                hash: [1; 32],
                public_sid: Ulid::parse("01jf5500000000000000000001").unwrap(),
                user_id: uid(A),
                now: T0,
                idle_seconds: 100,
                absolute_seconds: 1000,
                credential_row: 1,
                amr: amr_for(true),
            },
        )
    })
    .unwrap();
    (d, s)
}

fn gate_row(cookie: u8, on: &str, now: i64) -> NewGateSession {
    NewGateSession {
        cookie_hash: [cookie; 32],
        host: host(on),
        session_hash: [1; 32],
        now,
    }
}

fn with_gate(cookie: u8, on: &str, now: i64) -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, mut s) = store();
    s.write_tx(|tx| create(tx, &gate_row(cookie, on, now)))
        .unwrap();
    (d, s)
}

fn look(
    s: &nbm_store::Store,
    cookie: u8,
    on: &str,
    now: i64,
    epoch: Option<i64>,
) -> Option<GateHit> {
    s.read_tx(|tx| lookup(tx, &[cookie; 32], &host(on), now, epoch))
        .unwrap()
}

#[test]
fn lookup_requires_exact_host() {
    let (_d, s) = with_gate(9, SITE, T0);
    assert!(look(&s, 9, STAGING, T0 + 1, None).is_none());
    assert!(look(&s, 9, SITE, T0 + 1, None).is_some());
}

#[test]
fn lookup_live_with_roles() {
    let (_d, s) = with_gate(9, SITE, T0);
    let hit = look(&s, 9, SITE, T0 + 1, Some(T0)).unwrap();
    assert_eq!(
        hit,
        GateHit {
            session_hash: [1; 32],
            user_id: uid(A),
            live: true,
            last_seen_at: T0,
            roles: vec![role("member"), role("ops")],
        }
    );
}

#[test]
fn lookup_not_live_cases() {
    let cases: [(&str, &str, i64, Option<i64>); 6] = [
        ("ended", "UPDATE sessions SET ended_at = 1001", T0 + 1, None),
        ("idle passed", "", T0 + 100, None),
        (
            "absolute passed",
            "UPDATE sessions SET idle_expires_at = 5000",
            T0 + 1000,
            None,
        ),
        (
            "user disabled",
            "UPDATE users SET state = 'disabled' WHERE user_id = '01jf1000000000000000000001'",
            T0 + 1,
            None,
        ),
        (
            "credential deleted",
            "DELETE FROM credentials WHERE id = 1",
            T0 + 1,
            None,
        ),
        // The gate row is at or after the epoch; the realm session is before it.
        (
            "session before epoch",
            "UPDATE sessions SET created_at = 999",
            T0 + 1,
            Some(T0),
        ),
    ];
    for (name, mutate, now, epoch) in cases {
        let (_d, mut s) = with_gate(9, SITE, T0);
        if !mutate.is_empty() {
            s.write_tx(|tx| {
                tx.execute_batch(mutate).unwrap();
                Ok(())
            })
            .unwrap();
        }
        let hit = look(&s, 9, SITE, now, epoch).unwrap_or_else(|| panic!("{name}: no row"));
        assert!(!hit.live, "{name}: live");
        assert!(hit.roles.is_empty(), "{name}: roles {:?}", hit.roles);
        assert_eq!(hit.user_id, uid(A), "{name}");
    }
}

#[test]
fn gate_row_before_epoch_is_none() {
    let (_d, s) = with_gate(9, SITE, T0);
    assert!(look(&s, 9, SITE, T0 + 2, Some(T0 + 1)).is_none());
    assert!(look(&s, 9, SITE, T0 + 2, Some(T0)).is_some());
}

#[test]
fn create_then_delete() {
    let (_d, mut s) = with_gate(9, SITE, T0);
    // Another host's delete leaves the row; its own host's delete takes it, once.
    assert!(!s
        .write_tx(|tx| delete(tx, &[9; 32], &host(STAGING)))
        .unwrap());
    assert!(look(&s, 9, SITE, T0 + 1, None).is_some());
    assert!(s.write_tx(|tx| delete(tx, &[9; 32], &host(SITE))).unwrap());
    assert!(!s.write_tx(|tx| delete(tx, &[9; 32], &host(SITE))).unwrap());
    assert!(look(&s, 9, SITE, T0 + 1, None).is_none());
}

fn rows_on(s: &nbm_store::Store, on: &str) -> i64 {
    s.read_tx(|tx| {
        Ok(tx
            .query_row(
                "SELECT COUNT(*) FROM gate_sessions WHERE host = ?1",
                [on],
                |r| r.get(0),
            )
            .unwrap())
    })
    .unwrap()
}

#[test]
fn signing_in_to_a_host_again_replaces_older_rows() {
    let (_d, mut s) = with_gate(1, SITE, T0);
    for c in 2..=6u8 {
        assert!(s
            .write_tx(|tx| create(tx, &gate_row(c, SITE, T0 + i64::from(c))))
            .unwrap());
    }
    assert!(s
        .write_tx(|tx| create(tx, &gate_row(7, STAGING, T0)))
        .unwrap());
    assert_eq!(rows_on(&s, SITE), PER_HOST);
    assert!(
        look(&s, 6, SITE, T0 + 7, None).is_some(),
        "the newest stays"
    );
    assert!(
        look(&s, 5, SITE, T0 + 7, None).is_some(),
        "and the one before it"
    );
    assert!(look(&s, 4, SITE, T0 + 7, None).is_none());
    assert_eq!(rows_on(&s, STAGING), 1, "another host is untouched");
}

#[test]
fn a_session_holds_a_bounded_number_of_gate_rows() {
    let (_d, mut s) = store();
    s.write_tx(|tx| {
        tx.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {PER_SESSION}) \
             INSERT INTO gate_sessions SELECT randomblob(32), 'h' || i || '.example.com', \
             x'{}', {T0} FROM n;",
            "01".repeat(32)
        ))
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(!s.write_tx(|tx| create(tx, &gate_row(9, SITE, T0))).unwrap());
    assert_eq!(rows_on(&s, SITE), 0);
}

#[test]
fn user_end_takes_every_gate_row() {
    let (_d, mut s) = with_gate(9, SITE, T0);
    s.write_tx(|tx| create(tx, &gate_row(8, STAGING, T0)))
        .unwrap();
    assert!(look(&s, 8, STAGING, T0 + 1, None).is_some());
    s.write_tx(|tx| sessions::end(tx, EndScope::User(&uid(A)), EndReason::SignedOut, T0 + 1))
        .unwrap();
    assert!(look(&s, 9, SITE, T0 + 2, None).is_none());
    assert!(look(&s, 8, STAGING, T0 + 2, None).is_none());
}

#[test]
fn tampered_roles_fail_closed() {
    // Roles are keyed `(user_id, role)`, so each tampered name is a row of its own.
    for bad in ["", "ops ", " ops", "a b", "a\u{1f}b", "\u{1f}"] {
        let (_d, mut s) = with_gate(9, SITE, T0);
        s.write_tx(|tx| {
            tx.execute("INSERT INTO user_roles VALUES (?1, ?2)", [A, bad])
                .unwrap();
            Ok(())
        })
        .unwrap();
        let e = s
            .read_tx(|tx| lookup(tx, &[9; 32], &host(SITE), T0 + 1, None))
            .unwrap_err();
        assert!(
            matches!(e, nbm_store::StoreError::Tampered(_)),
            "{bad:?}: {e:?}"
        );
    }
}

#[test]
fn credential_of_another_user_is_not_live() {
    let (_d, mut s) = with_gate(9, SITE, T0);
    // Ann's session now points at Bob's credential (row 2).
    s.write_tx(|tx| {
        tx.execute_batch("UPDATE sessions SET credential_id = 2")
            .unwrap();
        Ok(())
    })
    .unwrap();
    let hit = look(&s, 9, SITE, T0 + 1, None).unwrap();
    assert!(!hit.live && hit.roles.is_empty());
}

#[test]
fn lookup_uses_primary_keys() {
    let (_d, s) = store();
    let plan = s.read_tx(lookup_plan).unwrap();
    // `gate_sessions g`, `sessions s`, `users u`, `credentials c`, `user_roles r`.
    for alias in ["g", "s", "u", "c", "r"] {
        let key = format!("SEARCH {alias} ");
        assert!(
            plan.iter().any(|line| line.starts_with(&key)),
            "{alias} is not a keyed search: {plan:#?}"
        );
    }
    // Every table, the correlated `user_roles` subquery included, is a keyed search.
    assert!(
        plan.iter().all(|line| !line.starts_with("SCAN")),
        "a table is scanned: {plan:#?}"
    );
}

/// Local latency measurement (spec §8): the query's share of the gate check's 1 ms target. It
/// reports p50/p95/p99 and asserts nothing about them.
/// Run in release, single-threaded, with nothing else building.
#[test]
#[ignore = "local latency measurement; run in release"]
fn gate_lookup_latency_1000_sessions() {
    const USERS: usize = 1_000;
    const TIMED: usize = 5_000;
    let (_d, p) = fresh();
    let mut s = admin(&p);
    let mut seed = String::new();
    for i in 0..USERS {
        let (u, row) = (format!("01jf{i:022}"), i + 1);
        seed.push_str(&format!(
            "INSERT INTO users VALUES ('{u}', randomblob(16), 'n', 'active', 0, 1, 1);\n\
             INSERT INTO credentials (id, user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES ({row}, '{u}', randomblob(16), x'00', 'key', 0, 0, 0, 1, 0);\n\
             INSERT INTO user_roles VALUES ('{u}', 'member'), ('{u}', 'ops');\n\
             INSERT INTO sessions VALUES (x'{i:064x}', '01jf55{i:020}', '{u}', {T0}, {T0}, \
             {idle}, {abs}, {T0}, {row}, 'a', NULL, NULL);\n\
             INSERT INTO gate_sessions VALUES (x'ff{i:062x}', '{SITE}', x'{i:064x}', {T0});\n",
            idle = T0 + 100_000,
            abs = T0 + 100_000,
        ));
    }
    s.write_tx(|tx| {
        tx.execute_batch(&seed).unwrap();
        Ok(())
    })
    .unwrap();
    drop(s);
    let front = nbm_store::open_store(&p, &realm(), nbm_store::OpenMode::Front).unwrap();
    let on = host(SITE);
    let cookies: Vec<[u8; 32]> = (0..USERS)
        .map(|i| {
            let mut c = [0u8; 32];
            c[0] = 0xff;
            c[24..].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            c
        })
        .collect();
    let mut one = |c: &[u8; 32]| {
        let t = std::time::Instant::now();
        let hit = front
            .read_tx(|tx| lookup(tx, c, &on, T0 + 1, Some(T0)))
            .unwrap()
            .unwrap();
        let d = t.elapsed();
        assert!(hit.live && hit.roles.len() == 2);
        d
    };
    for c in &cookies {
        one(c);
    }
    let mut times: Vec<_> = cookies.iter().cycle().take(TIMED).map(&mut one).collect();
    times.sort_unstable();
    let at = |q: usize| times[TIMED * q / 100 - 1];
    let (p50, p95, p99) = (at(50), at(95), at(99));
    println!(
        "gate lookup over {USERS} sessions, {TIMED} timed: p50 {p50:?} p95 {p95:?} p99 {p99:?}"
    );
}

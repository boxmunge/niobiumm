#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::purge::{purge_expired, Purged};
use rusqlite::{params, Transaction};

const NOW: i64 = 1_000_000;
/// One day before `NOW`: things that ended exactly here are kept, a second earlier go.
const CUT: i64 = NOW - 86_400;
const USER: &str = "01jf0000000000000000000001";

fn h(n: u8) -> Vec<u8> {
    vec![n; 32]
}

fn session(tx: &Transaction, n: u8, ended: Option<i64>) {
    tx.execute(
        "INSERT INTO sessions VALUES (?1, ?2, ?3, 1, 1, ?4, ?4, 1, NULL, '[]', ?5, NULL)",
        params![h(n), format!("sid{n}"), USER, NOW + 5, ended],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO gate_sessions VALUES (?1, 'shop.example.com', ?2, 1)",
        params![h(n.wrapping_add(100)), h(n)],
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn family(tx: &Transaction, n: u8, idle: i64, abs: i64, revoked: Option<i64>) {
    tx.execute(
        "INSERT INTO families VALUES (?1, ?2, 'cl', ?3, ?4, NULL, 0, 'openid', 1, ?5, ?6, ?7, NULL)",
        params![format!("fam{n}"), format!("gid{n}"), USER, h(n), idle, abs, revoked],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO refresh_tokens VALUES (?1, ?2, NULL, NULL, 1)",
        params![h(n.wrapping_add(50)), format!("fam{n}")],
    )
    .unwrap();
}

fn count(tx: &Transaction, table: &str) -> i64 {
    tx.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn purge_removes_only_rows_past_their_cutoffs() {
    let (_d, path) = fresh();
    let mut store = admin(&path);
    let far = NOW + 1_000_000;
    let purged = store
        .write_tx(|tx| {
            tx.execute(
                "INSERT INTO users VALUES (?1, ?2, 'n', 'active', 0, 1, 1)",
                params![USER, [1u8; 16].as_slice()],
            )
            .unwrap();
            for (n, exp) in [(1u8, NOW - 1), (2, NOW)] {
                tx.execute(
                    "INSERT INTO codes VALUES (?1, 'cl', 'u', 'c', NULL, 'openid', ?2, ?3, 1, '[]', ?4, NULL)",
                    params![h(n), h(9), USER, exp],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO ceremonies VALUES (?1, 'authenticate', ?2, ?2, NULL, NULL, x'00', ?3)",
                    params![h(n), h(8), exp],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO deny_jti VALUES (?1, ?2)",
                    params![format!("jti{n}"), exp],
                )
                .unwrap();
            }
            // A 10-minute bucket is gone one tick after its window ended; a live one is kept.
            for (n, start) in [(1u8, NOW - 601), (2, NOW - 600)] {
                tx.execute(
                    "INSERT INTO rate_buckets VALUES (?1, ?2, 1)",
                    params![h(n), start],
                )
                .unwrap();
            }
            session(tx, 1, Some(CUT - 1)); // ended just over a day ago: purged
            session(tx, 2, Some(CUT)); // ended exactly a day ago: kept
            session(tx, 3, None); // live: kept
            family(tx, 1, far, far, Some(CUT - 1)); // revoked over a day ago
            family(tx, 2, far, far, Some(CUT)); // revoked exactly a day ago
            family(tx, 3, far, CUT - 1, None); // expired absolutely over a day ago
            family(tx, 4, CUT - 1, far, None); // idle-expired over a day ago
            family(tx, 5, far, far, None); // live
            purge_expired(tx, NOW)
        })
        .unwrap();
    assert_eq!(
        purged,
        Purged {
            codes: 1,
            ceremonies: 1,
            rate_buckets: 1,
            deny_jti: 1,
            sessions: 1,
            gate_sessions: 1,
            families: 3,
            refresh_tokens: 3,
            enrolments: 0,
        }
    );
    store
        .read_tx(|tx| {
            for (table, left) in [
                ("codes", 1),
                ("ceremonies", 1),
                ("deny_jti", 1),
                ("rate_buckets", 1),
                ("sessions", 2),
                ("gate_sessions", 2),
                ("families", 2),
                ("refresh_tokens", 2),
                ("users", 1),
            ] {
                assert_eq!(count(tx, table), left, "{table}");
            }
            Ok(())
        })
        .unwrap();
    // Idempotent.
    let again = store.write_tx(|tx| purge_expired(tx, NOW)).unwrap();
    assert_eq!(again, Purged::default());
}

/// An ended session stays while a live family still names it (its refreshed ID tokens
/// need the sid), and goes with the family.
#[test]
fn purge_keeps_session_of_live_offline_family() {
    let (_d, path) = fresh();
    let mut store = admin(&path);
    let two_days_ago = NOW - 2 * 86_400;
    let far = NOW + 1_000_000;
    let purged = store
        .write_tx(|tx| {
            tx.execute(
                "INSERT INTO users VALUES (?1, ?2, 'n', 'active', 0, 1, 1)",
                params![USER, [1u8; 16].as_slice()],
            )
            .unwrap();
            session(tx, 1, Some(two_days_ago));
            tx.execute(
                "INSERT INTO families VALUES ('fam1', 'gid1', 'cl', ?1, ?2, NULL, 1, 'openid', 1, \
                 ?3, ?3, NULL, NULL)",
                params![USER, h(1), far],
            )
            .unwrap();
            purge_expired(tx, NOW)
        })
        .unwrap();
    assert_eq!(purged.sessions, 0);
    assert_eq!(store.read_tx(|tx| Ok(count(tx, "sessions"))).unwrap(), 1);
    let purged = store
        .write_tx(|tx| {
            tx.execute(
                "UPDATE families SET revoked_at = ?1, revoke_reason = 'revoked'",
                [two_days_ago],
            )
            .unwrap();
            purge_expired(tx, NOW)
        })
        .unwrap();
    assert_eq!((purged.sessions, purged.families), (1, 1));
    store
        .read_tx(|tx| {
            assert_eq!(count(tx, "sessions"), 0);
            assert_eq!(count(tx, "families"), 0);
            Ok(())
        })
        .unwrap();
}

/// A session nobody ended goes a day after its idle or absolute expiry, with its gate
/// sessions; while a live family names it, only its gate sessions go.
#[test]
fn purge_removes_sessions_that_expired_without_being_ended() {
    let (_d, path) = fresh();
    let mut store = admin(&path);
    let far = NOW + 1_000_000;
    let expiring = |tx: &Transaction, n: u8, idle: i64, abs: i64| {
        session(tx, n, None);
        tx.execute(
            "UPDATE sessions SET idle_expires_at = ?1, absolute_expires_at = ?2 \
             WHERE session_hash = ?3",
            params![idle, abs, h(n)],
        )
        .unwrap();
    };
    let purged = store
        .write_tx(|tx| {
            tx.execute(
                "INSERT INTO users VALUES (?1, ?2, 'n', 'active', 0, 1, 1)",
                params![USER, [1u8; 16].as_slice()],
            )
            .unwrap();
            expiring(tx, 1, CUT - 1, far); // idle-expired over a day ago: purged
            expiring(tx, 2, CUT + 10, CUT - 1); // absolutely expired over a day ago: purged
            expiring(tx, 3, CUT, CUT); // expired exactly a day ago: kept
            expiring(tx, 4, CUT - 1, far); // idle-expired, but a live family names it
            tx.execute(
                "INSERT INTO families VALUES ('fam4', 'gid4', 'cl', ?1, ?2, NULL, 1, 'openid', 1, \
                 ?3, ?3, NULL, NULL)",
                params![USER, h(4), far],
            )
            .unwrap();
            purge_expired(tx, NOW)
        })
        .unwrap();
    assert_eq!((purged.sessions, purged.gate_sessions), (2, 3));
    store
        .read_tx(|tx| {
            let left: Vec<String> = tx
                .prepare("SELECT public_sid FROM sessions ORDER BY public_sid")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(left, ["sid3", "sid4"]);
            let gates: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM gate_sessions WHERE session_hash = ?1",
                    [h(3)],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!((gates, count(tx, "gate_sessions")), (1, 1));
            Ok(())
        })
        .unwrap();
}

/// A live family keeps its unused token and the used ones rotated within the last day; older
/// used ones go.
#[test]
fn purge_trims_old_used_tokens_of_a_live_family() {
    let (_d, path) = fresh();
    let mut store = admin(&path);
    let far = NOW + 1_000_000;
    let purged = store
        .write_tx(|tx| {
            tx.execute(
                "INSERT INTO users VALUES (?1, ?2, 'n', 'active', 0, 1, 1)",
                params![USER, [1u8; 16].as_slice()],
            )
            .unwrap();
            family(tx, 1, far, far, None);
            for (n, used) in [(1u8, CUT - 1), (2, CUT)] {
                tx.execute(
                    "INSERT INTO refresh_tokens VALUES (?1, 'fam1', NULL, ?2, 1)",
                    params![h(n), used],
                )
                .unwrap();
            }
            purge_expired(tx, NOW)
        })
        .unwrap();
    assert_eq!(purged.refresh_tokens, 1);
    store
        .read_tx(|tx| {
            assert_eq!(count(tx, "refresh_tokens"), 2);
            Ok(())
        })
        .unwrap();
}

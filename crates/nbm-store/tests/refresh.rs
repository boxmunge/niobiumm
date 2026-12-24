#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::families::{create_first, NewFamily, OFFLINE_ABSOLUTE, OFFLINE_IDLE};
use nbm_store::members::revoke_family;
use nbm_store::refresh::*;
use nbm_store::sessions::{self, amr_for, EndReason, EndScope, NewSession};
use nbm_store::Store;
use nbm_testkit::seed::member_sql;
use nbm_types::{ClientId, Ulid, UserId};

const USER: &str = "01jf1000000000000000000001";
const SID: &str = "01jf5500000000000000000077";
const FAMILY: &str = "01jf2000000000000000000001";
const GID: &str = "01jf2000000000000000000002";
const CLIENT: &str = "cl_01jf0000000000000000000002";
const NOW: i64 = 5_000;
const SESSION: [u8; 32] = [3; 32];
const OLD: [u8; 32] = [7; 32];
const NEW: [u8; 32] = [8; 32];

fn ulid(s: &str) -> Ulid {
    Ulid::parse(s).unwrap()
}

fn user() -> UserId {
    UserId::parse(USER).unwrap()
}

/// A member with one passkey (credential row 1) and a session at `NOW`.
fn store() -> (tempfile_dir::Dir, Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| {
        tx.execute_batch(&member_sql(USER, "Ann", false, 1, 1))
            .unwrap();
        sessions::create(
            tx,
            &NewSession {
                hash: SESSION,
                public_sid: ulid(SID),
                user_id: user(),
                now: NOW,
                idle_seconds: 100,
                absolute_seconds: 1_000,
                credential_row: 1,
                amr: amr_for(false),
            },
        )
    })
    .unwrap();
    (d, s)
}

fn with_family(offline: bool) -> (tempfile_dir::Dir, Store) {
    let (d, mut s) = store();
    let f = NewFamily {
        family_id: ulid(FAMILY),
        public_gid: ulid(GID),
        client_id: ClientId::parse(CLIENT).unwrap(),
        user_id: user(),
        session_hash: SESSION,
        credential_row: 1,
        offline,
        scope: "openid offline_access".into(),
        now: NOW,
        session_absolute: NOW + 1_000,
    };
    s.write_tx(|tx| create_first(tx, &f, &OLD)).unwrap();
    (d, s)
}

fn find_at(s: &Store, h: &[u8; 32], epoch: Option<i64>) -> Option<RefreshRow> {
    s.read_tx(|tx| find(tx, h, epoch)).unwrap()
}

fn rotate_at(s: &mut Store, now: i64, idle: Option<i64>) -> bool {
    s.write_tx(|tx| rotate(tx, &OLD, &NEW, &ulid(FAMILY), now, idle))
        .unwrap()
}

/// `(token_hash, parent_hash, used_at)`.
type TokenRow = (Vec<u8>, Option<Vec<u8>>, Option<i64>);

fn token_rows(s: &Store) -> Vec<TokenRow> {
    s.read_tx(|tx| {
        let mut st = tx
            .prepare(
                "SELECT token_hash, parent_hash, used_at FROM refresh_tokens ORDER BY token_hash",
            )
            .unwrap();
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        Ok(rows)
    })
    .unwrap()
}

#[test]
fn find_reads_the_family() {
    let (_d, s) = with_family(true);
    let row = find_at(&s, &OLD, None).unwrap();
    assert_eq!(
        row,
        RefreshRow {
            family_id: ulid(FAMILY),
            public_gid: ulid(GID),
            client_id: ClientId::parse(CLIENT).unwrap(),
            user_id: user(),
            session_hash: SESSION,
            credential_row: Some(1),
            offline: true,
            scope: "openid offline_access".into(),
            idle_expires_at: NOW + OFFLINE_IDLE,
            absolute_expires_at: NOW + OFFLINE_ABSOLUTE,
            revoked: false,
            used: false,
        }
    );
    assert_eq!(find_at(&s, &[9; 32], None), None);
}

#[test]
fn rotate_marks_used_and_chains() {
    let (_d, mut s) = with_family(false);
    assert!(rotate_at(&mut s, NOW + 10, None));
    assert_eq!(
        token_rows(&s),
        vec![
            (OLD.to_vec(), None, Some(NOW + 10)),
            (NEW.to_vec(), Some(OLD.to_vec()), None),
        ]
    );
    assert!(!find_at(&s, &NEW, None).unwrap().used);
    assert!(find_at(&s, &OLD, None).unwrap().used);
    // A session-bound family's lifetimes do not move.
    let row = find_at(&s, &NEW, None).unwrap();
    assert_eq!(
        (row.idle_expires_at, row.absolute_expires_at),
        (NOW + 1_000, NOW + 1_000)
    );
}

#[test]
fn rotate_refuses_idle_for_session_bound() {
    let (_d, mut s) = with_family(false);
    let refused = s.write_tx(|tx| rotate(tx, &OLD, &NEW, &ulid(FAMILY), NOW + 10, Some(NOW + 99)));
    assert!(matches!(refused, Err(nbm_store::StoreError::Refused(_))));
    assert_eq!(
        token_rows(&s),
        vec![(OLD.to_vec(), None, None)],
        "rolled back"
    );
}

#[test]
fn rotate_twice_second_false_and_no_write() {
    let (_d, mut s) = with_family(true);
    assert!(rotate_at(&mut s, NOW + 10, Some(NOW + 10 + OFFLINE_IDLE)));
    let before = token_rows(&s);
    let lifetimes = find_at(&s, &NEW, None).unwrap().idle_expires_at;
    let again = s
        .write_tx(|tx| {
            rotate(
                tx,
                &OLD,
                &[9; 32],
                &ulid(FAMILY),
                NOW + 20,
                Some(NOW + 999_999),
            )
        })
        .unwrap();
    assert!(!again);
    assert_eq!(token_rows(&s), before);
    assert_eq!(find_at(&s, &NEW, None).unwrap().idle_expires_at, lifetimes);
}

#[test]
fn offline_rotation_idle_capped_at_absolute() {
    let (_d, mut s) = with_family(true);
    let absolute = NOW + OFFLINE_ABSOLUTE;
    let now = absolute - 100;
    let until = (now + OFFLINE_IDLE).min(absolute);
    assert!(rotate_at(&mut s, now, Some(until)));
    let row = find_at(&s, &NEW, None).unwrap();
    assert_eq!(row.idle_expires_at, absolute);
    assert_eq!(row.absolute_expires_at, absolute);
}

#[test]
fn undo_rotation_restores_old_token() {
    let (_d, mut s) = with_family(true);
    assert!(rotate_at(&mut s, NOW + 10, Some(NOW + 10 + OFFLINE_IDLE)));
    let undone = s
        .write_tx(|tx| undo_rotation(tx, &OLD, &NEW, &ulid(FAMILY)))
        .unwrap();
    assert!(undone);
    assert_eq!(token_rows(&s), vec![(OLD.to_vec(), None, None)]);
    assert!(!find_at(&s, &OLD, None).unwrap().used);
    assert_eq!(find_at(&s, &NEW, None), None);
    // The same token rotates again.
    assert!(rotate_at(&mut s, NOW + 20, None));
}

#[test]
fn undo_refused_when_family_revoked() {
    let (_d, mut s) = with_family(true);
    assert!(rotate_at(&mut s, NOW + 10, None));
    s.write_tx(|tx| revoke_family(tx, GID, "reuse", NOW + 11))
        .unwrap();
    let before = token_rows(&s);
    let undone = s
        .write_tx(|tx| undo_rotation(tx, &OLD, &NEW, &ulid(FAMILY)))
        .unwrap();
    assert!(!undone);
    assert_eq!(token_rows(&s), before);
    assert!(find_at(&s, &OLD, None).unwrap().used);
}

#[test]
fn undo_refused_when_new_token_used() {
    let (_d, mut s) = with_family(true);
    assert!(rotate_at(&mut s, NOW + 10, None));
    s.write_tx(|tx| rotate(tx, &NEW, &[9; 32], &ulid(FAMILY), NOW + 11, None))
        .unwrap();
    let before = token_rows(&s);
    let undone = s
        .write_tx(|tx| undo_rotation(tx, &OLD, &NEW, &ulid(FAMILY)))
        .unwrap();
    assert!(!undone);
    assert_eq!(token_rows(&s), before);
}

#[test]
fn find_respects_restore_epoch() {
    let (_d, mut s) = with_family(true);
    assert!(find_at(&s, &OLD, Some(NOW)).is_some());
    assert_eq!(find_at(&s, &OLD, Some(NOW + 1)), None);
    // A token minted after the epoch in a family created before it is still refused.
    assert!(rotate_at(&mut s, NOW + 10, None));
    assert_eq!(find_at(&s, &NEW, Some(NOW + 5)), None);
    assert!(find_at(&s, &NEW, Some(NOW)).is_some());
}

fn live_at(s: &Store, now: i64, epoch: Option<i64>) -> Option<LiveFamily> {
    s.read_tx(|tx| live_family(tx, &ulid(GID), now, epoch))
        .unwrap()
}

#[test]
fn live_family_offline_expiry_and_revoked() {
    let (_d, mut s) = with_family(true);
    let live = live_at(&s, NOW + 1, None).unwrap();
    assert_eq!(
        live,
        LiveFamily {
            client_id: ClientId::parse(CLIENT).unwrap(),
            user_id: user(),
            session_hash: SESSION,
            offline: true,
            credential_row: Some(1),
        }
    );
    assert_eq!(live_at(&s, NOW + OFFLINE_IDLE, None), None, "idle passed");
    s.write_tx(|tx| {
        tx.execute(
            "UPDATE families SET idle_expires_at = ?1",
            [NOW + OFFLINE_ABSOLUTE + 50],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(live_at(&s, NOW + OFFLINE_ABSOLUTE - 1, None).is_some());
    assert_eq!(
        live_at(&s, NOW + OFFLINE_ABSOLUTE, None),
        None,
        "absolute passed"
    );
    assert_eq!(
        live_at(&s, NOW + 1, Some(NOW + 1)),
        None,
        "before the epoch"
    );
    s.write_tx(|tx| revoke_family(tx, GID, "revoked", NOW + 2))
        .unwrap();
    assert_eq!(live_at(&s, NOW + 3, None), None, "revoked");
}

#[test]
fn live_family_session_bound_ignores_its_idle() {
    let (_d, s) = with_family(false);
    // Long past the family's own expiry: its session decides, not the family row.
    let live = live_at(&s, NOW + 50_000, None).unwrap();
    assert!(!live.offline);
}

#[test]
fn session_origin_survives_end() {
    let (_d, mut s) = store();
    s.write_tx(|tx| {
        sessions::end(
            tx,
            EndScope::Session(&SESSION),
            EndReason::SignedOut,
            NOW + 1,
        )
    })
    .unwrap();
    let origin = s
        .read_tx(|tx| session_origin(tx, &SESSION))
        .unwrap()
        .unwrap();
    assert_eq!(
        origin,
        SessionOrigin {
            public_sid: ulid(SID),
            auth_time: NOW,
            amr: amr_for(false).into(),
        }
    );
    assert_eq!(s.read_tx(|tx| session_origin(tx, &[9; 32])).unwrap(), None);
}

#[test]
fn live_by_sid_requires_active_user_and_unended() {
    let (_d, mut s) = store();
    let by_sid = |s: &Store, now: i64, epoch: Option<i64>| {
        s.read_tx(|tx| sessions::live_by_sid(tx, &ulid(SID), now, epoch))
            .unwrap()
    };
    assert_eq!(by_sid(&s, NOW + 1, None), Some(SESSION));
    assert_eq!(by_sid(&s, NOW + 100, None), None, "idle expired");
    assert_eq!(by_sid(&s, NOW + 1, Some(NOW + 1)), None, "before the epoch");
    assert_eq!(
        s.read_tx(|tx| sessions::live_by_sid(tx, &ulid(GID), NOW + 1, None))
            .unwrap(),
        None,
        "unknown sid"
    );
    s.write_tx(|tx| {
        tx.execute("UPDATE users SET state = 'disabled'", [])
            .unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(by_sid(&s, NOW + 1, None), None, "user disabled");
    s.write_tx(|tx| {
        tx.execute("UPDATE users SET state = 'active'", []).unwrap();
        sessions::end(
            tx,
            EndScope::Session(&SESSION),
            EndReason::SignedOut,
            NOW + 1,
        )
    })
    .unwrap();
    assert_eq!(by_sid(&s, NOW + 2, None), None, "ended");
}

#[test]
fn credential_alive_needs_the_users_row() {
    let (_d, mut s) = store();
    let other = UserId::parse("01jf1000000000000000000009").unwrap();
    s.write_tx(|tx| {
        tx.execute_batch(&member_sql(&other.to_string(), "Bob", false, 1, 1))
            .unwrap();
        Ok(())
    })
    .unwrap();
    let alive =
        |s: &Store, u: &UserId, row: i64| s.read_tx(|tx| credential_alive(tx, u, row)).unwrap();
    assert!(alive(&s, &user(), 1));
    assert!(!alive(&s, &user(), 2), "another user's row");
    assert!(alive(&s, &other, 2));
    s.write_tx(|tx| {
        tx.execute("DELETE FROM credentials WHERE id = 1", [])
            .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(!alive(&s, &user(), 1), "removed");
}

/// A used token stays findable (so reuse is still seen) for `USED_TOKEN_KEPT_SECS` after its
/// rotation; a later rotation removes it, and the family's newer tokens stay.
#[test]
fn rotation_keeps_used_tokens_only_for_the_window() {
    let (_d, mut s) = with_family(true);
    let fam = ulid(FAMILY);
    let t = |i: u8| [100 + i; 32];
    // OLD -> t0 at NOW+1, t0 -> t1 at NOW+2: two used tokens from the start.
    s.write_tx(|tx| rotate(tx, &OLD, &t(0), &fam, NOW + 1, None))
        .unwrap();
    s.write_tx(|tx| rotate(tx, &t(0), &t(1), &fam, NOW + 2, None))
        .unwrap();
    // Just inside the window both are kept and read as used.
    let inside = NOW + 1 + USED_TOKEN_KEPT_SECS;
    s.write_tx(|tx| rotate(tx, &t(1), &t(2), &fam, inside, None))
        .unwrap();
    assert!(find_at(&s, &OLD, None).unwrap().used);
    assert!(find_at(&s, &t(0), None).unwrap().used);
    // Past it, the next rotation removes the ones rotated more than the window ago.
    let past = NOW + 3 + USED_TOKEN_KEPT_SECS;
    s.write_tx(|tx| rotate(tx, &t(2), &t(3), &fam, past, None))
        .unwrap();
    assert_eq!(find_at(&s, &OLD, None), None);
    assert_eq!(find_at(&s, &t(0), None), None);
    assert!(find_at(&s, &t(1), None).unwrap().used);
    assert!(find_at(&s, &t(2), None).unwrap().used);
    assert!(!find_at(&s, &t(3), None).unwrap().used);
}

/// However many used tokens a family built up, each rotation removes several of its old ones,
/// so the tail shrinks rather than growing by one per rotation.
#[test]
fn rotation_shrinks_a_long_tail_of_old_tokens() {
    let (_d, mut s) = with_family(true);
    s.write_tx(|tx| {
        tx.execute_batch(&format!(
            "DELETE FROM refresh_tokens; \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100) \
             INSERT INTO refresh_tokens (token_hash, family_id, parent_hash, used_at, created_at) \
             SELECT randomblob(32), '{FAMILY}', NULL, {NOW}, {NOW} FROM n;"
        ))
        .unwrap();
        tx.execute(
            "INSERT INTO refresh_tokens VALUES (?1, ?2, NULL, NULL, ?3)",
            rusqlite::params![OLD.as_slice(), FAMILY, NOW],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(rotate_at(&mut s, NOW + USED_TOKEN_KEPT_SECS + 10, None));
    assert_eq!(token_rows(&s).len(), 102 - 16);
}

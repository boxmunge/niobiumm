#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::families::{create_first, NewFamily, OFFLINE_ABSOLUTE, OFFLINE_IDLE};
use nbm_store::members::revoke_family;
use nbm_store::refresh::*;
use nbm_store::sessions::{self, amr_for, EndReason, EndScope, NewSession};
use nbm_store::{Store, StoreError};
use nbm_testkit::seed::member_sql;
use nbm_types::{ClientId, Ulid, UserId};

const USER: &str = "01jf1000000000000000000001";
const SID: &str = "01jf5500000000000000000077";
const KEY: FamilyKey = [0x11; 32];
const GID: &str = "01jf2000000000000000000002";
const CLIENT: &str = "cl_01jf0000000000000000000002";
const NOW: i64 = 5_000;
const SESSION: [u8; 32] = [3; 32];
/// Token hashes by generation.
const T0: [u8; 32] = [7; 32];
const T1: [u8; 32] = [8; 32];
const T2: [u8; 32] = [9; 32];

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
        family: KEY,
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
    s.write_tx(|tx| create_first(tx, &f, &T0)).unwrap();
    (d, s)
}

fn presented(generation: u32, token_hash: [u8; 32]) -> Presented {
    Presented {
        family: KEY,
        generation,
        token_hash,
    }
}

fn find_at(s: &Store, g: u32, h: [u8; 32], now: i64) -> Option<RefreshRow> {
    s.read_tx(|tx| find(tx, &presented(g, h), now, None))
        .unwrap()
}

fn standing_at(s: &Store, g: u32, h: [u8; 32], now: i64) -> Standing {
    find_at(s, g, h, now).unwrap().standing
}

/// Finds the token `(g, h)` and rotates from it to `new`, in one transaction.
fn rotate_from(
    s: &mut Store,
    (g, h): (u32, [u8; 32]),
    new: [u8; 32],
    now: i64,
    idle: Option<i64>,
) -> Option<Rotation> {
    s.write_tx(|tx| {
        let row = find(tx, &presented(g, h), now, None)?.unwrap();
        rotate(tx, &row, &new, now, idle)
    })
    .unwrap()
}

/// `(token_hash, parent_hash, used_at, created_at)` by generation.
type TokenRow = (Vec<u8>, Option<Vec<u8>>, Option<i64>, i64);

fn token_rows(s: &Store) -> Vec<TokenRow> {
    s.read_tx(|tx| {
        let mut st = tx
            .prepare(
                "SELECT token_hash, parent_hash, used_at, created_at FROM refresh_tokens \
                 ORDER BY created_at",
            )
            .unwrap();
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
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
    let row = find_at(&s, 0, T0, NOW).unwrap();
    assert_eq!(
        row,
        RefreshRow {
            family: KEY,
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
            token_hash: T0,
            standing: Standing::Current,
            tokens: Tokens {
                generation: 0,
                current: T0,
                sibling: None,
                previous: None,
            },
        }
    );
    let other = Presented {
        family: [0x12; 32],
        ..presented(0, T0)
    };
    assert_eq!(s.read_tx(|tx| find(tx, &other, NOW, None)).unwrap(), None);
    assert_eq!(standing_at(&s, 0, T1, NOW), Standing::Unrecognised);
    assert_eq!(standing_at(&s, 1, T1, NOW), Standing::Unrecognised);
}

#[test]
fn rotate_moves_to_the_next_generation() {
    let (_d, mut s) = with_family(false);
    let r = rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    assert_eq!((r.after, r.before.generation), (T1, 0));
    assert_eq!(
        token_rows(&s),
        vec![
            (T0.to_vec(), None, Some(NOW + 10), 0),
            (T1.to_vec(), Some(T0.to_vec()), None, 1),
        ]
    );
    let row = find_at(&s, 1, T1, NOW + 10).unwrap();
    assert_eq!(row.standing, Standing::Current);
    assert_eq!(row.next_generation(), Some(2));
    // A session-bound family's lifetimes do not move.
    assert_eq!(
        (row.idle_expires_at, row.absolute_expires_at),
        (NOW + 1_000, NOW + 1_000)
    );
}

#[test]
fn rotate_refuses_idle_for_session_bound() {
    let (_d, mut s) = with_family(false);
    let refused = s.write_tx(|tx| {
        let row = find(tx, &presented(0, T0), NOW, None)?.unwrap();
        rotate(tx, &row, &T1, NOW + 10, Some(NOW + 99))
    });
    assert!(matches!(refused, Err(StoreError::Refused(_))));
    assert_eq!(
        token_rows(&s),
        vec![(T0.to_vec(), None, None, 0)],
        "rolled back"
    );
}

/// A copied token used first, then the real one days later: the late one is an older
/// generation, so it is a reuse however long it waited. A family keeps two token rows at most.
#[test]
fn an_older_generation_is_a_reuse_however_late_it_comes() {
    let (_d, mut s) = with_family(true);
    let t = |i: u32| {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&i.to_be_bytes());
        h[31] = 1;
        h
    };
    rotate_from(&mut s, (0, T0), t(1), NOW + 1, None).unwrap();
    for g in 1..500u32 {
        rotate_from(&mut s, (g, t(g)), t(g + 1), NOW + 1 + i64::from(g), None).unwrap();
        assert!(token_rows(&s).len() <= 2);
    }
    let later = NOW + 4 * 86_400;
    assert_eq!(standing_at(&s, 0, T0, later), Standing::Older);
    assert_eq!(standing_at(&s, 498, t(498), later), Standing::Older);
    assert_eq!(standing_at(&s, 499, t(499), later), Standing::Older);
    assert_eq!(standing_at(&s, 500, t(500), later), Standing::Current);
    assert_eq!(standing_at(&s, 501, t(501), later), Standing::Unrecognised);
    assert_eq!(token_rows(&s).len(), 2);
}

const T3: [u8; 32] = [10; 32];
const T4: [u8; 32] = [11; 32];

/// The previous generation's token, back within the retry window, is a retry: its rotation
/// adds a sibling beside the current token in the same generation, and both stay current.
/// The window runs from the rotation, and only one retry is served in it.
#[test]
fn a_retry_adds_a_sibling_within_the_window() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    let inside = NOW + 10 + RETRY_WINDOW_SECS - 1;
    let row = find_at(&s, 0, T0, inside).unwrap();
    assert_eq!(
        (row.standing, row.next_generation()),
        (Standing::Retry, Some(1))
    );
    let r = rotate_from(&mut s, (0, T0), T2, inside, None).unwrap();
    assert!(r.retry);
    assert_eq!(
        token_rows(&s),
        vec![
            (T0.to_vec(), None, Some(NOW + 10), 0),
            (T1.to_vec(), Some(T0.to_vec()), None, 1),
            (T2.to_vec(), Some(T0.to_vec()), None, 1),
        ]
    );
    assert_eq!(standing_at(&s, 1, T2, inside), Standing::Current);
    assert_eq!(standing_at(&s, 1, T1, inside), Standing::Current);
    assert_eq!(standing_at(&s, 1, T3, inside), Standing::Unrecognised);
    let again = find_at(&s, 0, T0, inside).unwrap();
    assert_eq!(
        (again.standing, again.next_generation()),
        (Standing::Contested, None)
    );
    assert_eq!(
        standing_at(&s, 0, T0, NOW + 10 + RETRY_WINDOW_SECS),
        Standing::Older
    );
}

/// A request whose clock reads earlier than the stored rotation (two refreshes stamped a
/// second apart that reach the store in the other order, or the clock stepped back) is
/// inside the window: a retry, then refused, never a reuse.
#[test]
fn a_request_stamped_before_the_rotation_is_inside_the_window() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 11, None).unwrap();
    assert_eq!(standing_at(&s, 0, T0, NOW + 10), Standing::Retry);
    let earliest = NOW + 11 - RETRY_WINDOW_SECS + 1;
    assert_eq!(standing_at(&s, 0, T0, earliest), Standing::Retry);
    rotate_from(&mut s, (0, T0), T2, NOW + 10, None).unwrap();
    assert_eq!(standing_at(&s, 0, T0, NOW + 10), Standing::Contested);
    assert_eq!(standing_at(&s, 0, T0, NOW + 41), Standing::Older);
}

/// The window is bounded on both sides: a request whose clock reads 30 seconds or more
/// earlier than the stored rotation (stamped by a clock that ran ahead, then stepped back) is
/// outside it, so the previous token is a reuse there as after the window.
#[test]
fn a_request_stamped_long_before_the_rotation_is_outside_the_window() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 3_600, None).unwrap();
    let edge = NOW + 3_600 - RETRY_WINDOW_SECS;
    assert_eq!(standing_at(&s, 0, T0, edge + 1), Standing::Retry);
    assert_eq!(standing_at(&s, 0, T0, edge), Standing::Older);
    assert_eq!(standing_at(&s, 0, T0, NOW), Standing::Older);
    let row = find_at(&s, 0, T0, NOW).unwrap();
    assert_eq!(row.next_generation(), None);
}

/// Rotating either token of a generation deletes the previous row and the other token. The
/// other one is then refused within the window of that rotation and a reuse after it.
#[test]
fn rotating_one_sibling_leaves_the_other_contested_then_older() {
    for (taken, other) in [(T1, T2), (T2, T1)] {
        let (_d, mut s) = with_family(true);
        rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
        rotate_from(&mut s, (0, T0), T2, NOW + 11, None).unwrap();
        rotate_from(&mut s, (1, taken), T3, NOW + 20, None).unwrap();
        assert_eq!(
            token_rows(&s),
            vec![
                (taken.to_vec(), None, Some(NOW + 20), 1),
                (T3.to_vec(), Some(taken.to_vec()), None, 2),
            ]
        );
        let edge = NOW + 20 + RETRY_WINDOW_SECS;
        assert_eq!(standing_at(&s, 1, other, edge - 1), Standing::Contested);
        assert_eq!(standing_at(&s, 1, other, edge), Standing::Older);
        assert_eq!(standing_at(&s, 0, T0, edge - 1), Standing::Older);
    }
}

/// A family holds three token rows at most, however retries and rotations interleave.
#[test]
fn a_family_keeps_three_token_rows_at_most() {
    let (_d, mut s) = with_family(true);
    let t = |i: u8| [i + 20; 32];
    let mut held = (0u32, T0);
    for i in 0..40u8 {
        let now = NOW + 100 * i64::from(i);
        rotate_from(&mut s, held, t(2 * i), now, None).unwrap();
        rotate_from(&mut s, held, t(2 * i + 1), now + 1, None).unwrap();
        assert_eq!(token_rows(&s).len(), 3);
        held = (held.0 + 1, if i % 2 == 0 { t(2 * i) } else { t(2 * i + 1) });
    }
}

#[test]
fn a_rotation_from_tokens_read_before_a_change_writes_nothing() {
    let (_d, mut s) = with_family(true);
    let stale = find_at(&s, 0, T0, NOW).unwrap();
    rotate_from(&mut s, (0, T0), T1, NOW + 10, Some(NOW + 10 + OFFLINE_IDLE)).unwrap();
    let before = token_rows(&s);
    let idle = find_at(&s, 1, T1, NOW + 10).unwrap().idle_expires_at;
    let again = s
        .write_tx(|tx| rotate(tx, &stale, &T2, NOW + 20, Some(NOW + 999_999)))
        .unwrap();
    assert_eq!(again, None);
    assert_eq!(token_rows(&s), before);
    assert_eq!(find_at(&s, 1, T1, NOW + 20).unwrap().idle_expires_at, idle);
}

#[test]
fn offline_rotation_idle_capped_at_absolute() {
    let (_d, mut s) = with_family(true);
    let absolute = NOW + OFFLINE_ABSOLUTE;
    let now = absolute - 100;
    let until = (now + OFFLINE_IDLE).min(absolute);
    rotate_from(&mut s, (0, T0), T1, now, Some(until)).unwrap();
    let row = find_at(&s, 1, T1, now).unwrap();
    assert_eq!(row.idle_expires_at, absolute);
    assert_eq!(row.absolute_expires_at, absolute);
}

#[test]
fn undo_rotation_puts_the_tokens_back() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    let before = token_rows(&s);
    let r = rotate_from(&mut s, (1, T1), T2, NOW + 20, None).unwrap();
    assert_eq!(
        s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(),
        Undo::Undone
    );
    assert_eq!(token_rows(&s), before);
    // A retry's rotation is undone the same way.
    let r = rotate_from(&mut s, (0, T0), T2, NOW + 20, None).unwrap();
    assert_eq!(
        s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(),
        Undo::Undone
    );
    assert_eq!(token_rows(&s), before);
    // The same token rotates again.
    assert!(rotate_from(&mut s, (1, T1), T2, NOW + 30, None).is_some());
}

/// A rotation from a token with a sibling, undone, brings back the sibling too.
#[test]
fn undo_brings_back_a_sibling_the_rotation_removed() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    rotate_from(&mut s, (0, T0), T2, NOW + 11, None).unwrap();
    let before = token_rows(&s);
    let r = rotate_from(&mut s, (1, T2), T3, NOW + 20, None).unwrap();
    assert_eq!(
        s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(),
        Undo::Undone
    );
    assert_eq!(token_rows(&s), before);
}

/// A rotation commits but is not delivered; a retry of the same token is served; then the
/// first rotation is undone. Only its own token goes: the retry's token stays current.
#[test]
fn undo_after_a_served_retry_removes_only_the_undelivered_token() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    let r = rotate_from(&mut s, (1, T1), T2, NOW + 20, None).unwrap();
    rotate_from(&mut s, (1, T1), T3, NOW + 21, None).unwrap();
    assert_eq!(
        s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(),
        Undo::Undone
    );
    assert_eq!(
        token_rows(&s),
        vec![
            (T1.to_vec(), None, Some(NOW + 20), 1),
            (T3.to_vec(), Some(T1.to_vec()), None, 2),
        ]
    );
    assert_eq!(standing_at(&s, 2, T3, NOW + 22), Standing::Current);
    // The other order: the retry's token is the undelivered one.
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    let r = rotate_from(&mut s, (0, T0), T2, NOW + 11, None).unwrap();
    assert_eq!(
        s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(),
        Undo::Undone
    );
    assert_eq!(standing_at(&s, 1, T1, NOW + 12), Standing::Current);
    assert_eq!(token_rows(&s).len(), 2);
}

/// Both a rotation and its retry go undelivered and are undone, in either order: the
/// presented token is current again.
#[test]
fn undoing_a_rotation_and_its_retry_puts_the_presented_token_back() {
    for retry_first in [false, true] {
        let (_d, mut s) = with_family(true);
        rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
        let a = rotate_from(&mut s, (1, T1), T2, NOW + 20, None).unwrap();
        let b = rotate_from(&mut s, (1, T1), T3, NOW + 21, None).unwrap();
        let order = if retry_first { [&b, &a] } else { [&a, &b] };
        for r in order {
            assert_eq!(s.write_tx(|tx| undo_rotation(tx, r)).unwrap(), Undo::Undone);
        }
        assert_eq!(standing_at(&s, 1, T1, NOW + 22), Standing::Current);
        assert!(rotate_from(&mut s, (1, T1), T4, NOW + 22, None).is_some());
    }
}

/// A generation with two tokens (a served retry): one of them rotates and is retried, and
/// both go undelivered. Undone retry first, every row comes back. Undone rotation first,
/// the rotation can't put back the other token of its generation, so the family must end
/// rather than keep only the presented token.
#[test]
fn undoing_a_rotation_that_shed_a_sibling_before_its_retry_ends_the_family() {
    const T3: [u8; 32] = [10; 32];
    const T4: [u8; 32] = [12; 32];
    for retry_first in [false, true] {
        let (_d, mut s) = with_family(true);
        rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
        rotate_from(&mut s, (0, T0), T2, NOW + 11, None).unwrap();
        let before = token_rows(&s);
        let a = rotate_from(&mut s, (1, T2), T3, NOW + 20, None).unwrap();
        let b = rotate_from(&mut s, (1, T2), T4, NOW + 21, None).unwrap();
        assert!(b.retry);
        if retry_first {
            for r in [&b, &a] {
                assert_eq!(s.write_tx(|tx| undo_rotation(tx, r)).unwrap(), Undo::Undone);
            }
            assert_eq!(token_rows(&s), before);
            assert_eq!(standing_at(&s, 1, T1, NOW + 22), Standing::Current);
        } else {
            assert_eq!(s.write_tx(|tx| undo_rotation(tx, &a)).unwrap(), Undo::Stuck);
        }
    }
}

#[test]
fn undo_does_nothing_when_family_revoked() {
    let (_d, mut s) = with_family(true);
    let r = rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    s.write_tx(|tx| revoke_family(tx, GID, "reuse", NOW + 11))
        .unwrap();
    let before = token_rows(&s);
    assert_eq!(s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(), Undo::Gone);
    assert_eq!(token_rows(&s), before);
}

#[test]
fn undo_refused_once_the_new_token_rotated() {
    let (_d, mut s) = with_family(true);
    let r = rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    rotate_from(&mut s, (1, T1), T2, NOW + 11, None).unwrap();
    let before = token_rows(&s);
    assert_eq!(s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(), Undo::Stuck);
    assert_eq!(token_rows(&s), before);
}

/// The undelivered token is gone once its sibling rotated: nothing to undo or end.
#[test]
fn undo_does_nothing_once_a_sibling_rotated_past_the_token() {
    let (_d, mut s) = with_family(true);
    rotate_from(&mut s, (0, T0), T1, NOW + 10, None).unwrap();
    let r = rotate_from(&mut s, (0, T0), T2, NOW + 11, None).unwrap();
    rotate_from(&mut s, (1, T1), T3, NOW + 12, None).unwrap();
    let before = token_rows(&s);
    assert_eq!(s.write_tx(|tx| undo_rotation(tx, &r)).unwrap(), Undo::Gone);
    assert_eq!(token_rows(&s), before);
}

#[test]
fn find_respects_restore_epoch() {
    let (_d, s) = with_family(true);
    let at = |epoch| {
        s.read_tx(|tx| find(tx, &presented(0, T0), NOW, epoch))
            .unwrap()
    };
    assert!(at(Some(NOW)).is_some());
    assert_eq!(at(Some(NOW + 1)), None);
}

#[test]
fn a_family_with_two_current_tokens_is_refused_loudly() {
    let (_d, mut s) = with_family(true);
    s.write_tx(|tx| {
        tx.execute(
            "INSERT INTO refresh_tokens VALUES (?1, ?2, NULL, NULL, 0)",
            rusqlite::params![T1.as_slice(), family_text(&KEY)],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    let got = s.read_tx(|tx| find(tx, &presented(0, T0), NOW, None));
    assert!(matches!(got, Err(StoreError::Tampered(_))), "{got:?}");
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

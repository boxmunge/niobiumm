#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::sessions::*;
use nbm_testkit::seed::*;
use nbm_types::{Ulid, UserId};

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";

fn uid(s: &str) -> UserId {
    UserId::parse(s).unwrap()
}

fn hash(n: u8) -> [u8; 32] {
    [n; 32]
}

fn store() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, p) = fresh();
    let mut s = admin(&p);
    s.write_tx(|tx| {
        tx.execute_batch(
            &[
                // One passkey each: A's is credential row 1, B's row 2.
                member_sql(A, "Ann", false, 1, 1),
                member_sql(B, "Bob", false, 1, 2),
            ]
            .concat(),
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    (d, s)
}

fn new(h: u8, sid: &str, user: &str, now: i64) -> NewSession {
    NewSession {
        hash: hash(h),
        public_sid: Ulid::parse(sid).unwrap(),
        user_id: uid(user),
        now,
        idle_seconds: 100,
        absolute_seconds: 1000,
        credential_row: if user == A { 1 } else { 2 },
        amr: amr_for(true),
    }
}

const SID: &str = "01jf5500000000000000000077";

/// `["hwk","user"]` when the credential is not backup-eligible.
#[test]
fn amr_device_bound_passkey_is_hwk() {
    assert_eq!(amr_for(false), r#"["hwk","user"]"#);
}

/// Otherwise (the credential is backup-eligible, a synced passkey) `["swk","user"]`.
#[test]
fn amr_synced_passkey_is_swk() {
    assert_eq!(amr_for(true), r#"["swk","user"]"#);
}

#[test]
fn create_sets_times_and_live_reads_them() {
    let (_d, mut s) = store();
    s.write_tx(|tx| create(tx, &new(1, SID, A, 50))).unwrap();
    let live = s
        .read_tx(|tx| live(tx, &hash(1), 60, None))
        .unwrap()
        .unwrap();
    assert_eq!(live.public_sid, Ulid::parse(SID).unwrap());
    assert_eq!(live.user_id, uid(A));
    assert_eq!(live.auth_time, 50);
    assert_eq!(live.credential_row, Some(1));
    assert_eq!(live.absolute_expires_at, 1050);
}

#[test]
fn create_overflow_is_refused() {
    let (_d, mut s) = store();
    let mut n = new(1, SID, A, i64::MAX - 5);
    n.idle_seconds = 100;
    let err = s.write_tx(|tx| create(tx, &n)).unwrap_err();
    assert!(matches!(err, nbm_store::StoreError::Refused(_)));
}

#[test]
fn live_requires_all_conditions() {
    let (_d, mut s) = store();
    s.write_tx(|tx| {
        for (h, sid) in [
            (1u8, "01jf5500000000000000000071"),
            (2, "01jf5500000000000000000072"),
            (3, "01jf5500000000000000000073"),
            (4, "01jf5500000000000000000074"),
            (5, "01jf5500000000000000000075"),
        ] {
            create(tx, &new(h, sid, A, 50))?;
        }
        // 2: ended; 3: idle-expired; 4: absolute-expired; 5: user disabled below.
        tx.execute(
            "UPDATE sessions SET ended_at = 55 WHERE session_hash = ?1",
            [hash(2).as_slice()],
        )
        .unwrap();
        tx.execute(
            "UPDATE sessions SET idle_expires_at = 80 WHERE session_hash = ?1",
            [hash(3).as_slice()],
        )
        .unwrap();
        tx.execute(
            "UPDATE sessions SET absolute_expires_at = 80 WHERE session_hash = ?1",
            [hash(4).as_slice()],
        )
        .unwrap();
        create(tx, &new(6, "01jf5500000000000000000076", B, 50))?;
        tx.execute(
            "UPDATE users SET state = 'disabled' WHERE user_id = ?1",
            [B],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    let at = |h: u8, epoch: Option<i64>| {
        s.read_tx(|tx| live(tx, &hash(h), 90, epoch))
            .unwrap()
            .is_some()
    };
    // Re-create 1/5 with long expiry: only 1 stays live at 90 with idle 100.
    assert!(at(1, None));
    assert!(at(5, None));
    assert!(!at(2, None));
    assert!(!at(3, None));
    assert!(!at(4, None));
    assert!(!at(6, None));
    assert!(at(1, Some(50)));
    assert!(!at(1, Some(51)));
    assert!(!at(9, None));
}

#[test]
fn live_requires_the_sessions_passkey() {
    let (_d, mut s) = store();
    s.write_tx(|tx| {
        create(tx, &new(1, "01jf5500000000000000000071", A, 50))?;
        // A session pointing at another member's passkey is not live either.
        let mut other = new(2, "01jf5500000000000000000072", A, 50);
        other.credential_row = 2;
        create(tx, &other)
    })
    .unwrap();
    let sid = Ulid::parse("01jf5500000000000000000071").unwrap();
    let at = |s: &mut nbm_store::Store, h: u8| {
        s.read_tx(|tx| live(tx, &hash(h), 60, None))
            .unwrap()
            .is_some()
    };
    assert!(at(&mut s, 1));
    assert!(!at(&mut s, 2));
    s.write_tx(|tx| {
        tx.execute("DELETE FROM credentials WHERE id = 1", [])
            .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(!at(&mut s, 1));
    let by_sid = s.read_tx(|tx| live_by_sid(tx, &sid, 60, None)).unwrap();
    assert!(by_sid.is_none());
}

#[test]
fn touch_at_most_once_a_minute() {
    let (_d, mut s) = store();
    s.write_tx(|tx| create(tx, &new(1, SID, A, 100))).unwrap();
    assert!(!s.write_tx(|tx| touch(tx, &hash(1), 130, 100)).unwrap());
    assert!(s.write_tx(|tx| touch(tx, &hash(1), 161, 100)).unwrap());
    let (idle, abs): (i64, i64) = s
        .read_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT idle_expires_at, absolute_expires_at FROM sessions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!((idle, abs), (261, 1100));
}

#[test]
fn set_auth_time_updates_and_missing_is_tampered() {
    let (_d, mut s) = store();
    s.write_tx(|tx| create(tx, &new(1, SID, A, 100))).unwrap();
    s.write_tx(|tx| set_auth_time(tx, &hash(1), 150, amr_for(true)))
        .unwrap();
    let l = s
        .read_tx(|tx| live(tx, &hash(1), 151, None))
        .unwrap()
        .unwrap();
    assert_eq!(l.auth_time, 150);
    assert_eq!(l.amr, amr_for(true));
    assert_eq!(l.credential_row, Some(1));
    let err = s
        .write_tx(|tx| set_auth_time(tx, &hash(9), 150, amr_for(true)))
        .unwrap_err();
    assert!(matches!(err, nbm_store::StoreError::Refused(_)));
}

#[test]
fn touch_does_not_revive_expired_sessions() {
    let (_d, mut s) = store();
    s.write_tx(|tx| create(tx, &new(1, SID, A, 100))).unwrap();
    // Idle expiry is 200; at 500 the session is expired but not ended.
    assert!(!s.write_tx(|tx| touch(tx, &hash(1), 500, 100)).unwrap());
    let row: (i64, i64) = s
        .read_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT last_seen_at, idle_expires_at FROM sessions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!(row, (100, 200));
}

#[test]
fn reason_strings() {
    assert_eq!(EndReason::SignedOut.as_str(), "signed_out");
    assert_eq!(EndReason::SignoutEverywhere.as_str(), "signout_everywhere");
    assert_eq!(EndReason::CredentialRemoved.as_str(), "credential_removed");
    assert_eq!(EndReason::Superseded.as_str(), "superseded");
}

fn seeded() -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, mut s) = store();
    s.write_tx(|tx| {
        tx.execute_batch(&holdings_sql(A, B)).unwrap();
        tx.execute_batch(&bystander_sql(A)).unwrap();
        Ok(())
    })
    .unwrap();
    (d, s)
}

fn n(s: &mut nbm_store::Store, q: &str) -> i64 {
    s.read_tx(|tx| Ok(tx.query_row(q, [], |r| r.get(0)).unwrap()))
        .unwrap()
}

#[test]
fn end_session_scope_keeps_offline_families() {
    let (_d, mut s) = seeded();
    // Session 0x91 carries one online and one offline family.
    let ended = s
        .write_tx(|tx| {
            end(
                tx,
                EndScope::Session(&hash(0x91)),
                EndReason::SignedOut,
                200,
            )
        })
        .unwrap();
    assert_eq!(ended.sids, vec![Ulid::parse(BYSTANDER_SID).unwrap()]);
    assert_eq!(ended.families_revoked, 1);
    assert_eq!(n(&mut s, "SELECT count(*) FROM families WHERE session_hash = x'9191919191919191919191919191919191919191919191919191919191919191' AND revoked_at IS NULL"), 1);
    assert_eq!(
        n(
            &mut s,
            "SELECT count(*) FROM sessions WHERE end_reason = 'signed_out'"
        ),
        1
    );
    let reason: String = s
        .read_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT revoke_reason FROM families WHERE public_gid = ?1",
                    [BYSTANDER_GIDS[0]],
                    |r| r.get(0),
                )
                .unwrap())
        })
        .unwrap();
    assert_eq!(reason, "signed_out");
}

#[test]
fn end_credential_scope_revokes_offline_from_that_credential_only() {
    let (_d, mut s) = seeded();
    s.write_tx(|tx| {
        tx.execute_batch(
            "UPDATE sessions SET credential_id = 7 WHERE public_sid = '01jf5500000000000000000001';
             UPDATE sessions SET credential_id = 8 WHERE public_sid = '01jf5500000000000000000002';
             UPDATE families SET credential_id = 7, offline = 1 WHERE public_gid = '01jf6600000000000000000001';
             UPDATE families SET credential_id = 8, offline = 1 WHERE public_gid = '01jf6600000000000000000002';",
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    let a = uid(A);
    let ended = s
        .write_tx(|tx| {
            end(
                tx,
                EndScope::Credential { user: &a, row: 7 },
                EndReason::CredentialRemoved,
                200,
            )
        })
        .unwrap();
    assert_eq!(ended.sids, vec![Ulid::parse(HOLD_LIVE_SIDS[0]).unwrap()]);
    assert_eq!(ended.families_revoked, 1);
    let live_b: i64 = n(
        &mut s,
        "SELECT count(*) FROM families WHERE public_gid = '01jf6600000000000000000002' AND revoked_at IS NULL",
    );
    assert_eq!(live_b, 1);
    assert_eq!(
        n(&mut s, "SELECT count(*) FROM sessions WHERE public_sid = '01jf5500000000000000000002' AND ended_at IS NULL"),
        1
    );
}

/// Removing a passkey also revokes the session-bound families of the sessions it ends, even
/// when a family does not record the credential itself.
#[test]
fn end_credential_scope_revokes_families_of_the_sessions_it_ends() {
    let (_d, mut s) = seeded();
    s.write_tx(|tx| {
        tx.execute_batch(&format!(
            "UPDATE sessions SET credential_id = 7 WHERE public_sid = '{}';",
            HOLD_LIVE_SIDS[0]
        ))
        .unwrap();
        Ok(())
    })
    .unwrap();
    let a = uid(A);
    let ended = s
        .write_tx(|tx| {
            end(
                tx,
                EndScope::Credential { user: &a, row: 7 },
                EndReason::CredentialRemoved,
                200,
            )
        })
        .unwrap();
    assert_eq!(ended.sids, vec![Ulid::parse(HOLD_LIVE_SIDS[0]).unwrap()]);
    assert_eq!(ended.families_revoked, 2);
    assert_eq!(
        n(
            &mut s,
            "SELECT count(*) FROM families WHERE revoked_at IS NULL AND session_hash = x'10101010\
             10101010101010101010101010101010101010101010101010101010'"
        ),
        0
    );
    // The bystander session's families belong to a session the removal did not end.
    assert_eq!(
        n(
            &mut s,
            "SELECT count(*) FROM families WHERE revoked_at IS NULL AND session_hash = x'91919191\
             91919191919191919191919191919191919191919191919191919191'"
        ),
        2
    );
}

#[test]
fn end_user_scope_ends_everything() {
    let (_d, mut s) = seeded();
    let a = uid(A);
    let ended = s
        .write_tx(|tx| end(tx, EndScope::User(&a), EndReason::SignoutEverywhere, 200))
        .unwrap();
    let mut want: Vec<Ulid> = HOLD_LIVE_SIDS
        .iter()
        .chain(&[BYSTANDER_SID])
        .map(|x| Ulid::parse(x).unwrap())
        .collect();
    want.sort();
    assert_eq!(ended.sids, want);
    // Two live holdings families + two bystander families.
    assert_eq!(ended.families_revoked, 4);
    assert_eq!(n(&mut s, "SELECT count(*) FROM sessions WHERE user_id = '01jf1000000000000000000001' AND ended_at IS NULL"), 0);
    assert_eq!(n(&mut s, "SELECT count(*) FROM families WHERE user_id = '01jf1000000000000000000001' AND revoked_at IS NULL"), 0);
    // The seed's already-ended session keeps its gate row; both live ones lost theirs.
    assert_eq!(n(&mut s, "SELECT count(*) FROM gate_sessions"), 1);
    assert_eq!(
        n(
            &mut s,
            "SELECT count(*) FROM codes WHERE user_id = '01jf1000000000000000000001'"
        ),
        0
    );
    // Both seeded codes hang off sessions this test ends (bystander is seeded for A here).
    assert_eq!(n(&mut s, "SELECT count(*) FROM codes"), 0);
}

#[test]
fn members_end_session_drops_codes() {
    let (_d, mut s) = seeded();
    // Code 0x60 belongs to session hash 0x10.
    assert_eq!(n(&mut s, "SELECT count(*) FROM codes"), 2);
    s.write_tx(|tx| nbm_store::members::end_session(tx, HOLD_LIVE_SIDS[0], "signed_out", 200))
        .unwrap();
    assert_eq!(
        n(&mut s, "SELECT count(*) FROM codes WHERE session_hash = x'1010101010101010101010101010101010101010101010101010101010101010'"),
        0
    );
    assert_eq!(n(&mut s, "SELECT count(*) FROM codes"), 1);
}

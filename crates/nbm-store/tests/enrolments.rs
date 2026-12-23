#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::enrol::live_invite;
use nbm_store::enrolments::{self, NewEnrolment, Outcome};
use nbm_store::member_pages::pending_invites_page;
use nbm_store::members::pending_invites;
use nbm_store::purge::{purge_expired, GRACE_SECS};
use nbm_types::{ClientId, InviteId, RoleName, UserId};

const NOW: i64 = 1_000_000;
const CLIENT: &str = "cl_01jf0000000000000000000002";
const OTHER_CLIENT: &str = "cl_01jf0000000000000000000003";
const USER: &str = "01jf0000000000000000000001";

fn inv(n: u8) -> InviteId {
    InviteId::parse(&format!("inv_01jf00000000000000000000{n:02}")).unwrap()
}

fn new(n: u8, client: &str, created_at: i64, expires_at: i64) -> NewEnrolment {
    NewEnrolment {
        invite_id: inv(n),
        token_hash: [n; 32],
        client_id: ClientId::parse(client).unwrap(),
        roles: vec![RoleName::parse("staff").unwrap()],
        name_hint: Some("Ann".into()),
        created_at,
        expires_at,
    }
}

fn user() -> UserId {
    UserId::parse(USER).unwrap()
}

#[test]
fn enrolment_rows_hidden_from_invites_and_lists() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|tx| enrolments::insert(tx, &new(1, CLIENT, NOW, NOW + 600)))
        .unwrap();
    s.write_tx(|tx| {
        assert_eq!(live_invite(tx, &[1; 32], NOW)?, None);
        assert!(pending_invites(tx, NOW)?.is_empty());
        assert!(pending_invites_page(tx, NOW, None, 10)?.is_empty());
        let (admin_flag, by): (i64, String) = tx
            .query_row("SELECT realm_admin, created_by FROM invites", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((admin_flag, by.as_str()), (0, CLIENT));
        assert!(enrolments::live_by_token(tx, &[1; 32], NOW)?.is_some());
        Ok(())
    })
    .unwrap();
}

#[test]
fn consume_once_records_outcome() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|tx| enrolments::insert(tx, &new(1, CLIENT, NOW, NOW + 600)))
        .unwrap();
    s.write_tx(|tx| {
        assert_eq!(enrolments::consumed_for(tx, &inv(1), &user())?, None);
        let live = enrolments::live_by_id(tx, &inv(1), NOW)?.unwrap();
        assert_eq!(live.client_id.to_string(), CLIENT);
        assert_eq!(live.expires_at, NOW + 600);
        let got = enrolments::consume(tx, &inv(1), &user(), Outcome::Existing, NOW + 1)?;
        assert_eq!(got.unwrap().invite_id, inv(1));
        assert!(enrolments::consume(tx, &inv(1), &user(), Outcome::New, NOW + 2)?.is_none());
        assert!(enrolments::live_by_token(tx, &[1; 32], NOW + 2)?.is_none());
        assert_eq!(
            enrolments::consumed_for(tx, &inv(1), &user())?,
            Some(Outcome::Existing)
        );
        let other = UserId::parse("01jf0000000000000000000009").unwrap();
        assert_eq!(enrolments::consumed_for(tx, &inv(1), &other)?, None);
        Ok(())
    })
    .unwrap();
}

#[test]
fn consume_refuses_expired_and_ordinary_invites() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|tx| {
        enrolments::insert(tx, &new(1, CLIENT, NOW, NOW + 10))?;
        assert!(enrolments::consume(tx, &inv(1), &user(), Outcome::New, NOW + 10)?.is_none());
        tx.execute(
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, \
             created_at, expires_at) VALUES (?1, ?2, '[]', 0, 'x', 1, ?3)",
            rusqlite::params![inv(2).to_string(), [2u8; 32].as_slice(), NOW + 100],
        )
        .unwrap();
        assert!(enrolments::live_by_id(tx, &inv(2), NOW)?.is_none());
        assert!(enrolments::consume(tx, &inv(2), &user(), Outcome::New, NOW)?.is_none());
        Ok(())
    })
    .unwrap();
}

#[test]
fn live_count_and_created_since() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|tx| {
        enrolments::insert(tx, &new(1, CLIENT, NOW - 300, NOW + 600))?;
        enrolments::insert(tx, &new(2, CLIENT, NOW - 100, NOW + 600))?;
        enrolments::insert(tx, &new(3, CLIENT, NOW - 50, NOW - 10))?; // expired
        enrolments::insert(tx, &new(4, OTHER_CLIENT, NOW - 50, NOW + 600))?;
        enrolments::consume(tx, &inv(4), &user(), Outcome::New, NOW)?;
        let c = ClientId::parse(CLIENT).unwrap();
        assert_eq!(enrolments::live_count(tx, NOW, &[c])?, 2);
        // A client that no longer has `enrolment` configured holds no part of the cap.
        assert_eq!(enrolments::live_count(tx, NOW, &[])?, 0);
        assert_eq!(
            enrolments::created_since(tx, &c, NOW - 200)?,
            (2, Some(NOW - 100))
        );
        assert_eq!(
            enrolments::created_since(tx, &c, NOW - 400)?,
            (3, Some(NOW - 300))
        );
        assert_eq!(enrolments::created_since(tx, &c, NOW + 1)?, (0, None));
        Ok(())
    })
    .unwrap();
}

#[test]
fn purge_drops_enrolments_after_grace() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    let cut = NOW - GRACE_SECS;
    let purged = s
        .write_tx(|tx| {
            enrolments::insert(tx, &new(1, CLIENT, 1, cut - 1))?; // expired past grace
            enrolments::insert(tx, &new(2, CLIENT, 1, cut))?; // exactly at the cutoff: kept
            enrolments::insert(tx, &new(3, CLIENT, 1, NOW + 600))?;
            enrolments::consume(tx, &inv(3), &user(), Outcome::New, cut - 1)?; // consumed past grace
            enrolments::insert(tx, &new(4, CLIENT, 1, NOW + 600))?;
            enrolments::consume(tx, &inv(4), &user(), Outcome::New, cut)?; // kept
                                                                           // An ordinary invite expired long ago is not touched.
            tx.execute(
                "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, \
                 created_at, expires_at) VALUES (?1, ?2, '[]', 0, 'x', 1, 2)",
                rusqlite::params![inv(5).to_string(), [5u8; 32].as_slice()],
            )
            .unwrap();
            purge_expired(tx, NOW)
        })
        .unwrap();
    assert_eq!(purged.enrolments, 2);
    let left: i64 = s
        .read_tx(|tx| {
            Ok(tx
                .query_row("SELECT COUNT(*) FROM invites", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();
    assert_eq!(left, 3);
}

#[test]
fn stats_invited_excludes_enrolments() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|tx| enrolments::insert(tx, &new(1, CLIENT, NOW, NOW + 600)))
        .unwrap();
    let stats = s
        .read_tx(|tx| nbm_store::stats::realm_stats(tx, NOW, &[]))
        .unwrap();
    assert_eq!(stats.invited, 0);
}

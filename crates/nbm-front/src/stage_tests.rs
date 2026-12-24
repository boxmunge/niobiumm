#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::*;
use crate::cache::fixtures::{realm, sample_config, REALM_A};
use crate::cache::restore::Opened;
use crate::cache::store::RealmStores;
use crate::log::{Captured, Logger};
use nbm_journal::staged::{StagedEvent, MAX_STAGED_BYTES};
use nbm_store::witness::write_gen;
use nbm_store::{create_store, outbox, Pool};
use nbm_types::paths::Paths;
use nbm_types::{InviteId, RoleName, SystemClock};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const GEN: [u8; 32] = [0x5a; 32];
const USER: &str = "01jf0000000000000000000010";

fn ulid(s: &str) -> Ulid {
    Ulid::parse(s).unwrap()
}

fn every_event() -> Vec<FrontEvent> {
    let user_id = ulid(USER);
    let cred = CredentialId::parse(&"A".repeat(MAX_CREDENTIAL_ID_CHARS - 1)).unwrap();
    let role = RoleName::parse("staff").unwrap();
    let id = ulid("01jf0000000000000000000011");
    vec![
        FrontEvent::UserCreated { user_id },
        FrontEvent::UserDisabled { user_id },
        FrontEvent::UserEnabled { user_id },
        FrontEvent::UserReinvited { user_id },
        FrontEvent::CredentialAdded {
            user_id,
            credential_id: cred.clone(),
        },
        FrontEvent::CredentialRemoved {
            user_id,
            credential_id: cred,
        },
        FrontEvent::RoleAssigned {
            user_id,
            role: role.clone(),
            enrolment: None,
        },
        FrontEvent::RoleUnassigned { user_id, role },
        FrontEvent::RealmAdminGranted { user_id },
        FrontEvent::RealmAdminRevoked { user_id },
        FrontEvent::SessionEnded { user_id, sid: id },
        FrontEvent::SignoutEverywhere { user_id },
        FrontEvent::FamilyRevoked {
            gid: id,
            reason: RevokeReason::Reuse,
        },
        FrontEvent::FamilyRevoked {
            gid: id,
            reason: RevokeReason::Revoked,
        },
        FrontEvent::FamilyRevoked {
            gid: id,
            reason: RevokeReason::ClientMismatch,
        },
        FrontEvent::JtiDenied { jti: id },
        FrontEvent::InviteVoided {
            invite_id: InviteId::parse("inv_01jf0000000000000000000012").unwrap(),
        },
    ]
}

fn actors() -> [ClaimedActor; 3] {
    [
        ClaimedActor::User(ulid(USER)),
        ClaimedActor::Client(ClientId::parse("cl_01jf0000000000000000000002").unwrap()),
        ClaimedActor::System,
    ]
}

#[test]
fn every_front_event_accepted_by_admin_parser() {
    let events = every_event();
    let names: std::collections::BTreeSet<&str> = events.iter().map(FrontEvent::name).collect();
    assert_eq!(names.len(), 15, "one instance of each of the 15 events");
    for event in events {
        for actor in actors() {
            let staged = Staged {
                event: event.clone(),
                actor,
            };
            let row = staged.to_row(1_700_000_000);
            assert!(row.len() <= MAX_STAGED_BYTES, "{} bytes", row.len());
            let parsed = StagedEvent::parse(&row)
                .unwrap_or_else(|r| panic!("{}: refused {r:?}", event.name()));
            assert_eq!(parsed.event.as_str(), event.name());
            assert_eq!(parsed.claimed_at, 1_700_000_000);
            assert_eq!(
                nbm_types::canonical_json(&serde_json::from_slice(&row).unwrap()),
                row
            );
        }
    }
}

#[test]
fn credential_id_rule() {
    assert!(CredentialId::parse("").is_err());
    assert!(CredentialId::parse("A").is_err(), "length 1 mod 4");
    assert!(CredentialId::parse("AAAAA").is_err(), "length 1 mod 4");
    assert!(CredentialId::parse("AA").is_ok());
    assert!(CredentialId::parse("Ab-_").is_ok());
    assert!(CredentialId::parse("AA=").is_err(), "no padding");
    assert!(CredentialId::parse("A+/A").is_err(), "base64url only");
    assert!(
        CredentialId::parse("AB").is_err(),
        "non-canonical trailing bits"
    );
    assert!(CredentialId::parse(&"A".repeat(MAX_CREDENTIAL_ID_CHARS)).is_ok());
    assert!(CredentialId::parse(&"A".repeat(MAX_CREDENTIAL_ID_CHARS + 3)).is_err());
}

#[test]
fn revoke_reasons_match_reason_rule() {
    for r in [
        RevokeReason::Reuse,
        RevokeReason::Revoked,
        RevokeReason::ClientMismatch,
    ] {
        let s = r.as_str();
        let mut b = s.bytes();
        assert!(b.next().is_some_and(|c| c.is_ascii_lowercase()) && s.len() <= 32);
        assert!(b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'));
    }
}

struct Env {
    _root: tempfile::TempDir,
    paths: Paths,
    ctx: RealmCtx,
    cap: Captured,
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

fn env(rt: &tokio::runtime::Runtime) -> Env {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path().canonicalize().unwrap());
    fs::create_dir_all(paths.stores_dir()).unwrap();
    fs::create_dir_all(paths.witness_dir()).unwrap();
    fs::create_dir_all(paths.outbox_pending_dir()).unwrap();
    let id = realm(REALM_A);
    create_store(&paths.store(&id), &id, GEN).unwrap();
    crate::http::test_env::sync_config_copy(
        &paths.store(&id),
        &sample_config(REALM_A, "shop", "auth.example.com", &[]),
    );
    write_gen(&paths.witness_dir(), &id, GEN).unwrap();
    let (logger, cap) = Logger::capture();
    let stores = RealmStores::new(
        paths.clone(),
        Pool::new(),
        logger.clone(),
        Duration::from_secs(300),
    )
    .unwrap();
    let (store, opened) = rt.block_on(stores.get(&id)).unwrap();
    let Opened::Ready {
        restore_epoch,
        rate_salt,
    } = opened
    else {
        panic!("not ready: {opened:?}")
    };
    let config = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    let ctx = RealmCtx {
        realm_id: id,
        slug: config.realm.slug.clone(),
        host: config.realm.auth_host.clone(),
        config: Arc::new(config),
        store,
        restore_epoch,
        rate_salt,
        clock: Arc::new(SystemClock),
        logger,
        browser_failures: std::sync::Arc::new(crate::rate_browser::BrowserFailures::new(
            crate::rate_table::KeyBudget::new(crate::log::Logger::capture().0),
        )),
    };
    Env {
        _root: root,
        paths,
        ctx,
        cap,
    }
}

impl Env {
    fn marker(&self) -> PathBuf {
        self.paths.outbox_pending_dir().join(REALM_A)
    }

    fn rows(&self, rt: &tokio::runtime::Runtime) -> Vec<Vec<u8>> {
        rt.block_on(self.ctx.store.read(|tx| outbox::read(tx, 100)))
            .unwrap()
            .into_iter()
            .map(|(_, r)| r)
            .collect()
    }

    fn users(&self, rt: &tokio::runtime::Runtime) -> i64 {
        rt.block_on(self.ctx.store.read(|tx| {
            tx.query_row("SELECT count(*) FROM users", [], |r| r.get(0))
                .map_err(|e| StoreError::Tampered(e.to_string()))
        }))
        .unwrap()
    }

    fn events(&self, name: &str) -> usize {
        self.cap
            .lines()
            .iter()
            .filter(|l| l["event"] == name)
            .count()
    }
}

fn insert_user(tx: &Transaction) -> Result<&'static str, StoreError> {
    tx.execute(
        "INSERT INTO users VALUES (?1, zeroblob(16), 'Ann', 'active', 0, 1, 1)",
        [USER],
    )
    .map_err(|e| StoreError::Tampered(e.to_string()))?;
    Ok("inserted")
}

fn two_events() -> Vec<Staged> {
    let user_id = ulid(USER);
    vec![
        Staged {
            event: FrontEvent::UserCreated { user_id },
            actor: ClaimedActor::System,
        },
        Staged {
            event: FrontEvent::RealmAdminGranted { user_id },
            actor: ClaimedActor::User(user_id),
        },
    ]
}

#[test]
fn staged_write_commits_change_and_events_together() {
    let rt = rt();
    let e = env(&rt);
    let out = rt
        .block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap();
    assert_eq!(out, "inserted");
    assert_eq!(e.users(&rt), 1);
    let rows = e.rows(&rt);
    assert_eq!(rows.len(), 2);
    let parsed: Vec<_> = rows
        .iter()
        .map(|r| StagedEvent::parse(r).unwrap().event.as_str())
        .collect();
    assert_eq!(parsed, ["user.created", "realm_admin.granted"]);
    let meta = fs::metadata(e.marker()).unwrap();
    assert_eq!(meta.len(), 0);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    // A second touch neither fails nor truncates what is there.
    fs::write(e.marker(), b"x").unwrap();
    let events = vec![Staged {
        event: FrontEvent::SignoutEverywhere {
            user_id: ulid(USER),
        },
        actor: ClaimedActor::System,
    }];
    rt.block_on(staged_write(&e.ctx, |_| Ok(()), events))
        .unwrap();
    assert_eq!(fs::read(e.marker()).unwrap(), b"x");
    assert_eq!(e.rows(&rt).len(), 3);
}

#[test]
fn staged_write_rolls_back_events_when_f_fails() {
    let rt = rt();
    let e = env(&rt);
    let err = rt
        .block_on(staged_write(
            &e.ctx,
            |tx| {
                insert_user(tx)?;
                Err::<(), _>(StoreError::Tampered("boom".into()))
            },
            two_events(),
        ))
        .unwrap_err();
    assert!(err.message.contains("boom"), "{err:?}");
    assert_eq!(e.users(&rt), 0);
    assert!(e.rows(&rt).is_empty());
    assert!(!e.marker().exists());
}

#[test]
fn empty_events_refused() {
    let rt = rt();
    let e = env(&rt);
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, Vec::new()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(err.fix.contains("RealmStore::write"), "{err:?}");
    assert_eq!(e.users(&rt), 0, "f never ran");
    assert!(e.rows(&rt).is_empty());
    assert!(!e.marker().exists());
}

#[test]
fn marker_touch_failure_still_ok() {
    let rt = rt();
    let e = env(&rt);
    let dir = e.paths.outbox_pending_dir();
    fs::remove_dir(&dir).unwrap();
    fs::write(&dir, b"").unwrap();
    rt.block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap();
    assert_eq!(e.events("marker_touch_failed"), 1);
    let line = e
        .cap
        .lines()
        .into_iter()
        .find(|l| l["event"] == "marker_touch_failed")
        .unwrap();
    assert_eq!(line["level"], "error");
    assert_eq!(line["realm"], "shop");
    assert_eq!(e.users(&rt), 1);
    assert_eq!(e.rows(&rt).len(), 2);
}

#[test]
fn missing_marker_directory_logs_once_and_still_commits() {
    let rt = rt();
    let e = env(&rt);
    fs::remove_dir(e.paths.outbox_pending_dir()).unwrap();
    rt.block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap();
    for _ in 0..2 {
        rt.block_on(staged_write(&e.ctx, |_| Ok(()), two_events()))
            .unwrap();
    }
    assert_eq!(e.events("marker_touch_failed"), 1, "coalesced per realm");
    assert_eq!(e.rows(&rt).len(), 6, "every write committed");
}

#[test]
fn staged_write_with_empty_events_touches_no_marker() {
    let rt = rt();
    let e = env(&rt);
    let out = rt
        .block_on(staged_write_with(&e.ctx, |tx| {
            Ok((insert_user(tx)?, Vec::new()))
        }))
        .unwrap();
    assert_eq!(out, "inserted");
    assert_eq!(e.users(&rt), 1);
    assert!(e.rows(&rt).is_empty());
    assert!(!e.marker().exists());
}

#[test]
fn staged_write_with_stages_returned_events() {
    let rt = rt();
    let e = env(&rt);
    let out = rt
        .block_on(granting_write_with(&e.ctx, |tx| {
            Ok((insert_user(tx)?, two_events()))
        }))
        .unwrap();
    assert_eq!(out, "inserted");
    assert_eq!(e.rows(&rt).len(), 2);
    assert!(e.marker().exists());
}

#[test]
fn staged_write_leaves_its_marker_when_the_caller_stops_waiting() {
    let rt = rt();
    let e = env(&rt);
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let (entered, inside) = tokio::sync::oneshot::channel::<()>();
    let write = staged_write(
        &e.ctx,
        move |tx| {
            entered.send(()).unwrap();
            wait.recv().unwrap();
            insert_user(tx)
        },
        two_events(),
    );
    // The caller stops waiting once the change is running, before it commits.
    rt.block_on(async {
        tokio::select! {
            _ = write => panic!("the write finished before it was released"),
            _ = inside => {}
        }
    });
    release.send(()).unwrap();
    // The next turn on the realm's connection runs after the commit and its touch.
    assert_eq!(e.rows(&rt).len(), 2);
    assert!(e.marker().exists());
}

#[test]
fn revoke_reasons_match_store_constants() {
    assert_eq!(
        RevokeReason::UserDisabled.as_str(),
        nbm_store::member_admin::REASON_DISABLED
    );
    assert_eq!(
        RevokeReason::UserReinvited.as_str(),
        nbm_store::member_admin::REASON_REINVITED
    );
    // The same word a passkey removal ends its sessions with.
    assert_eq!(
        RevokeReason::CredentialRemoved.as_str(),
        nbm_store::sessions::EndReason::CredentialRemoved.as_str()
    );
    assert_eq!(
        RevokeReason::CredentialRemoved.as_str(),
        "credential_removed"
    );
}

#[test]
fn grants_access_matches_the_journal_list() {
    for event in every_event() {
        let journal = nbm_journal::Event::parse(event.name()).unwrap();
        assert_eq!(
            event.grants_access(),
            journal.access_granting(),
            "{}",
            event.name()
        );
    }
}

fn revocation() -> Vec<Staged> {
    vec![Staged {
        event: FrontEvent::SignoutEverywhere {
            user_id: ulid(USER),
        },
        actor: ClaimedActor::System,
    }]
}

fn mark_journal_full(e: &Env) {
    let path =
        nbm_store::witness::witness_journal_full_path(&e.paths.witness_dir(), &e.ctx.realm_id);
    fs::write(path, b"").unwrap();
}

#[test]
fn a_full_journal_pauses_grants_and_still_stages_revocations() {
    let rt = rt();
    let e = env(&rt);
    mark_journal_full(&e);
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady);
    assert!(err.message.contains("quota"), "{}", err.message);
    assert_eq!(e.users(&rt), 0, "the change rolled back with its events");
    assert!(e.rows(&rt).is_empty());
    rt.block_on(staged_write(&e.ctx, |_| Ok(()), revocation()))
        .unwrap();
    assert_eq!(e.rows(&rt).len(), 1);
}

#[test]
fn low_journal_space_pauses_grants_and_still_stages_revocations() {
    let rt = rt();
    let e = env(&rt);
    fs::write(
        nbm_store::witness::witness_space_low_path(&e.paths.witness_dir()),
        b"",
    )
    .unwrap();
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady);
    assert!(err.message.contains("free space"), "{}", err.message);
    assert_eq!(e.users(&rt), 0, "the change rolled back with its events");
    assert!(e.rows(&rt).is_empty());
    rt.block_on(staged_write(&e.ctx, |_| Ok(()), revocation()))
        .unwrap();
    assert_eq!(e.rows(&rt).len(), 1);
}

#[test]
fn a_large_backlog_pauses_grants_and_still_stages_revocations() {
    let rt = rt();
    let e = env(&rt);
    rt.block_on(e.ctx.store.write(|tx| {
        for _ in 0..GRANT_BACKLOG_CAP {
            outbox::stage(tx, b"{}")?;
        }
        Ok(())
    }))
    .unwrap();
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap_err();
    assert!(err.message.contains("waiting"), "{}", err.message);
    assert_eq!(e.users(&rt), 0);
    rt.block_on(staged_write(&e.ctx, |_| Ok(()), revocation()))
        .unwrap();
}

fn write_intent_op(e: &Env, op: &str) {
    fs::write(intent_path(e), format!("{{\"op\": \"{op}\"}}")).unwrap();
}

fn intent_path(e: &Env) -> PathBuf {
    nbm_store::witness::witness_intent_path(&e.paths.witness_dir(), &e.ctx.realm_id)
}

/// An intent record older than a running op leaves one: an interrupted op's.
fn write_interrupted_intent(e: &Env, op: &str) {
    write_intent_op(e, op);
    let old =
        std::time::SystemTime::now() - crate::admin_busy::RUNNING_AGE - Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(intent_path(e))
        .unwrap()
        .set_modified(old)
        .unwrap();
}

#[test]
fn an_unfinished_admin_op_pauses_grants_and_still_stages_revocations() {
    let rt = rt();
    let e = env(&rt);
    write_interrupted_intent(&e, "member.disable");
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady);
    assert!(err.message.contains("member.disable"), "{}", err.message);
    assert_eq!(e.users(&rt), 0, "the change rolled back with its events");
    assert!(e.rows(&rt).is_empty());
    rt.block_on(staged_write(&e.ctx, |_| Ok(()), revocation()))
        .unwrap();
    assert_eq!(e.rows(&rt).len(), 1);
}

#[test]
fn an_open_flush_intent_does_not_pause_grants() {
    let rt = rt();
    let e = env(&rt);
    write_intent_op(&e, nbm_store::witness::FLUSH_INTENT_OP);
    rt.block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap();
    assert_eq!(e.users(&rt), 1);
}

#[test]
fn a_grant_waits_for_an_admin_record_that_clears_within_the_wait() {
    let rt = rt();
    let e = env(&rt);
    write_intent_op(&e, "member.enable");
    let path = nbm_store::witness::witness_intent_path(&e.paths.witness_dir(), &e.ctx.realm_id);
    let clear = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        fs::remove_file(path).unwrap();
    });
    rt.block_on(staged_write(&e.ctx, insert_user, two_events()))
        .unwrap();
    clear.join().unwrap();
    assert_eq!(e.users(&rt), 1);
}

fn insert_member(id: &'static str) -> impl FnOnce(&Transaction) -> Result<(), StoreError> {
    move |tx| {
        tx.execute(
            "INSERT INTO users VALUES (?1, randomblob(16), 'Ann', 'active', 0, 1, 1)",
            [id],
        )
        .map_err(|e| StoreError::Tampered(e.to_string()))?;
        Ok(())
    }
}

fn created(id: &str) -> Vec<Staged> {
    vec![Staged {
        event: FrontEvent::UserCreated { user_id: ulid(id) },
        actor: ClaimedActor::System,
    }]
}

#[test]
fn grants_keep_working_through_a_long_admin_op() {
    let rt = rt();
    let e = env(&rt);
    write_intent_op(&e, "realm.apply");
    let path = intent_path(&e);
    // The op runs for 2.5 seconds; grants arrive at its start and in its middle.
    let clear = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2500));
        fs::remove_file(path).unwrap();
    });
    let first = staged_write(&e.ctx, insert_member(USER), created(USER));
    let second = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let other = "01jf0000000000000000000011";
        staged_write(&e.ctx, insert_member(other), created(other)).await
    };
    let (first, second) = rt.block_on(async { tokio::join!(first, second) });
    first.unwrap();
    second.unwrap();
    clear.join().unwrap();
    assert_eq!(e.users(&rt), 2);
}

#[test]
fn a_grant_waits_for_a_running_op_at_most_the_wait_holding_no_lock() {
    let rt = rt();
    let e = env(&rt);
    write_intent_op(&e, "keys.rotate");
    let start = std::time::Instant::now();
    let grant = staged_write(&e.ctx, insert_user, two_events());
    // Meanwhile a sign-out goes through at once: the waiting grant holds no lock.
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = std::time::Instant::now();
        staged_write(&e.ctx, |_| Ok(()), revocation())
            .await
            .unwrap();
        start.elapsed()
    };
    let (granted, revoked) = rt.block_on(async { tokio::join!(grant, revoke) });
    let err = granted.unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady);
    assert!(err.message.contains("keys.rotate"), "{}", err.message);
    let waited = start.elapsed();
    assert!(
        waited >= crate::admin_busy::WAIT,
        "the grant waited {waited:?}"
    );
    assert!(
        waited < crate::admin_busy::WAIT + Duration::from_secs(2),
        "the grant waited {waited:?}"
    );
    assert!(
        revoked < Duration::from_millis(500),
        "the sign-out took {revoked:?}"
    );
    assert_eq!(e.users(&rt), 0);
    assert_eq!(e.rows(&rt).len(), 1);
}

#[test]
fn an_interrupted_op_refuses_grants_at_once_and_sign_outs_never_wait() {
    let rt = rt();
    let e = env(&rt);
    write_interrupted_intent(&e, "member.reinvite");
    let grants = async {
        let start = std::time::Instant::now();
        for _ in 0..20 {
            let r = staged_write(&e.ctx, insert_user, two_events()).await;
            assert_eq!(r.unwrap_err().code, ErrorCode::RealmNotReady);
        }
        start.elapsed()
    };
    let revoke = async {
        let start = std::time::Instant::now();
        staged_write(&e.ctx, |_| Ok(()), revocation())
            .await
            .unwrap();
        start.elapsed()
    };
    let (grants, revoked) = rt.block_on(async { tokio::join!(grants, revoke) });
    assert!(grants < Duration::from_secs(1), "20 grants took {grants:?}");
    assert!(
        revoked < Duration::from_millis(500),
        "the sign-out took {revoked:?}"
    );
    assert_eq!(e.users(&rt), 0);
    assert_eq!(e.rows(&rt).len(), 1);
}

#[test]
fn a_sign_out_never_waits_for_a_running_admin_op() {
    let rt = rt();
    let e = env(&rt);
    write_intent_op(&e, "member.disable");
    let start = std::time::Instant::now();
    rt.block_on(staged_write_with(&e.ctx, |_| Ok(((), revocation()))))
        .unwrap();
    rt.block_on(staged_write(&e.ctx, |_| Ok(()), revocation()))
        .unwrap();
    let took = start.elapsed();
    assert!(
        took < Duration::from_millis(500),
        "the sign-outs took {took:?}"
    );
    assert_eq!(e.rows(&rt).len(), 2);
}

#[test]
fn a_grant_through_the_non_granting_write_is_refused_as_a_bug() {
    let rt = rt();
    let e = env(&rt);
    let err = rt
        .block_on(staged_write_with(&e.ctx, |tx| {
            Ok((insert_user(tx)?, two_events()))
        }))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);
    assert_eq!(e.users(&rt), 0);
    assert!(e.rows(&rt).is_empty());
}

/// Commits configuration revision 2 (the request still holds revision 1): `edit` changes it.
fn commit_revision_2(e: &Env, edit: impl FnOnce(&mut RealmConfig)) {
    let mut cfg = (*e.ctx.config).clone();
    cfg.realm.revision = 2;
    edit(&mut cfg);
    fs::create_dir_all(e.paths.config_dir()).unwrap();
    nbm_store::write_config(&e.paths.config_dir(), &cfg).unwrap();
    crate::http::test_env::sync_config_copy(&e.paths.store(&e.ctx.realm_id), &cfg);
}

fn assign_staff() -> Vec<Staged> {
    let user_id = ulid(USER);
    let mut ev = two_events();
    ev.push(Staged {
        event: FrontEvent::RoleAssigned {
            user_id,
            role: RoleName::parse("staff").unwrap(),
            enrolment: None,
        },
        actor: ClaimedActor::User(user_id),
    });
    ev
}

const APP: &str = "cl_01jf0000000000000000000002";

/// `assign_staff`, the role granted through the app client's enrolment.
fn enrol_staff() -> Vec<Staged> {
    let mut ev = assign_staff();
    if let Some(Staged {
        event: FrontEvent::RoleAssigned { enrolment, .. },
        ..
    }) = ev.last_mut()
    {
        *enrolment = Some(ClientId::parse(APP).unwrap());
    }
    ev
}

/// Revision 2 gives the app client an enrolment granting `roles`.
fn app_enrols(roles: &'static [&'static str]) -> impl FnOnce(&mut RealmConfig) {
    move |cfg| {
        cfg.clients[0].enrolment = Some(nbm_store::config::EnrolmentCfg {
            roles: roles.iter().map(|r| RoleName::parse(r).unwrap()).collect(),
            name_hint: false,
        });
    }
}

#[test]
fn an_enrolment_grant_the_new_revision_still_allows_goes_through() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, app_enrols(&["staff"]));
    rt.block_on(staged_write(&e.ctx, insert_user, enrol_staff()))
        .unwrap();
    assert_eq!(e.users(&rt), 1);
}

#[test]
fn an_enrolment_grant_of_a_role_the_new_revision_took_from_the_client_is_refused() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, app_enrols(&[]));
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, enrol_staff()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady, "{}", err.message);
    assert!(err.message.contains("staff"), "{}", err.message);
    assert_eq!(e.users(&rt), 0);
    // The same grant made outside an enrolment still holds: the role is active.
    rt.block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap();
}

#[test]
fn a_grant_still_valid_under_a_new_revision_goes_through() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, |cfg| {
        let mut extra = cfg.roles[0].clone();
        extra.name = RoleName::parse("auditor").unwrap();
        cfg.roles.push(extra);
    });
    rt.block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap();
    assert_eq!(e.users(&rt), 1);
}

#[test]
fn a_grant_the_new_revision_no_longer_allows_is_refused_with_the_reason() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, |cfg| {
        cfg.roles[0].state = nbm_store::config::RoleState::Disabled;
        cfg.roles[0].disabled_at = Some(1_700_000_001);
    });
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict, "{}", err.message);
    assert!(err.message.contains("staff"), "{}", err.message);
    assert_eq!(e.users(&rt), 0);
}

#[test]
fn a_store_ahead_of_the_configuration_file_is_refused_for_a_retry() {
    let rt = rt();
    let e = env(&rt);
    let mut cfg = (*e.ctx.config).clone();
    cfg.realm.revision = 3;
    crate::http::test_env::sync_config_copy(&e.paths.store(&e.ctx.realm_id), &cfg);
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady, "{}", err.message);
}

/// Holds the realm store's write lock from another connection for `hold`, or until the
/// returned sender is dropped.
fn hold_write_lock(
    e: &Env,
    hold: Duration,
) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let path = e.paths.store(&e.ctx.realm_id);
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let (held, is_held) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || {
        let c = rusqlite::Connection::open(path).unwrap();
        c.execute_batch("BEGIN IMMEDIATE").unwrap();
        held.send(()).unwrap();
        let _ = stopped.recv_timeout(hold);
        c.execute_batch("ROLLBACK").unwrap();
    });
    is_held.recv().unwrap();
    (stop, t)
}

#[test]
fn a_grant_whose_waits_pass_the_deadline_is_refused_uncommitted() {
    let rt = rt();
    let e = env(&rt);
    // A running admin op for 4 seconds, then a write lock held for longer than the rest.
    write_intent_op(&e, "realm.apply");
    let path = intent_path(&e);
    let clear = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(4));
        fs::remove_file(path).unwrap();
    });
    let (stop, holder) = hold_write_lock(&e, Duration::from_secs(12));
    let start = std::time::Instant::now();
    let err = rt
        .block_on(crate::deadline::within(staged_write(
            &e.ctx,
            insert_user,
            two_events(),
        )))
        .unwrap_err();
    let took = start.elapsed();
    drop(stop);
    holder.join().unwrap();
    clear.join().unwrap();
    assert_eq!(err.code, ErrorCode::RealmNotReady, "{}", err.message);
    assert!(took < Duration::from_secs(9), "refused after {took:?}");
    assert!(
        took >= crate::deadline::REQUEST_DEADLINE - Duration::from_millis(500),
        "refused after {took:?}"
    );
    assert_eq!(e.users(&rt), 0, "nothing was committed");
    assert!(e.rows(&rt).is_empty());
}

#[test]
fn a_grant_inside_the_deadline_is_unaffected() {
    let rt = rt();
    let e = env(&rt);
    let start = std::time::Instant::now();
    rt.block_on(crate::deadline::within(staged_write(
        &e.ctx,
        insert_user,
        two_events(),
    )))
    .unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(e.users(&rt), 1);
}

#[test]
fn a_grant_committed_near_the_deadline_answers_at_once() {
    let rt = rt();
    let e = env(&rt);
    let (_stop, holder) = hold_write_lock(&e, Duration::from_millis(6500));
    let start = std::time::Instant::now();
    let out = rt
        .block_on(crate::deadline::within(staged_write(
            &e.ctx,
            insert_user,
            two_events(),
        )))
        .unwrap();
    let took = start.elapsed();
    holder.join().unwrap();
    assert_eq!(out, "inserted");
    assert!(
        took < Duration::from_millis(7500),
        "answered after {took:?}"
    );
    assert_eq!(e.users(&rt), 1);
}

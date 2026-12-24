//! Replay on a temp journal directory and a fresh store, with lines sealed directly
use super::*;
use nbm_journal::history::superseded_name;
use nbm_journal::{Actor, JournalLine, ZERO_HASH};
use nbm_store::{create_store, open_store, OpenMode, Store, StoreError};
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_types::RealmId;
use rusqlite::Connection;
use serde_json::json;
use std::io::Write;
use std::path::PathBuf;

const NOW: i64 = 1_766_140_800;
const U1: &str = "01jf1000000000000000000001";
const U2: &str = "01jf1000000000000000000002";
const U8: &str = "01jf1000000000000000000008";
const U9: &str = "01jf1000000000000000000009";
const A: &str = "cl_01jf0000000000000000000001";
const B: &str = "cl_01jf0000000000000000000002";

struct J {
    _dir: tempfile::TempDir,
    jdir: PathBuf,
    store_path: PathBuf,
    id: RealmId,
    store: Store,
    prev: Head,
}

/// A configuration view with these roles and app clients, plus a gate client.
fn cfg(roles: &[&str], apps: &[&str], gate: &str) -> Value {
    let roles: Vec<Value> = roles
        .iter()
        .map(|r| json!({"name": r, "state": "active"}))
        .collect();
    let mut clients: Vec<Value> = apps
        .iter()
        .map(|c| json!({"client_id": c, "kind": "app"}))
        .collect();
    clients.push(json!({"client_id": gate, "kind": "gate"}));
    json!({"roles": roles, "clients": clients})
}

fn applied(rev: u64, config: Value) -> Value {
    json!({"revision": rev, "config": config})
}

fn user(u: &str) -> Value {
    json!({"user_id": u})
}

fn role(u: &str, r: &str) -> Value {
    json!({"user_id": u, "role": r})
}

fn cred(u: &str, n: u8) -> Value {
    json!({"user_id": u, "credential_id": URL_SAFE_NO_PAD.encode([n; 16])})
}

/// A user (active or not) holding credentials `creds` (16 bytes of `n` each) and `roles`.
fn member(u: &str, active: bool, creds: &[u8], roles: &[&str]) -> String {
    let state = if active { "active" } else { "disabled" };
    let mut s =
        format!("INSERT INTO users VALUES ('{u}', randomblob(16), 'n', '{state}', 1, 1, 1);\n");
    for n in creds {
        s.push_str(&format!(
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES ('{u}', x'{}', x'00', 'k', 0, 0, 0, 1, 0);\n",
            format!("{n:02x}").repeat(16)
        ));
    }
    for r in roles {
        s.push_str(&format!("INSERT INTO user_roles VALUES ('{u}', '{r}');\n"));
    }
    s
}

/// A realm whose journal holds `realm.created` and `realm.applied` (rev 1: roles staff and
/// ops, apps A and B), with U1 (active, two passkeys, both roles) and U2 (disabled, one
/// passkey) in the store.
fn j() -> J {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let jdir = root.join("journal");
    std::fs::create_dir(&jdir).unwrap();
    let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
    let store_path = root.join("store.db");
    create_store(&store_path, &id, [1; 32]).unwrap();
    let store = open_store(&store_path, &id, OpenMode::Admin).unwrap();
    let prev = Head {
        seq: 0,
        hash: ZERO_HASH,
    };
    let mut j = J {
        _dir: dir,
        jdir,
        store_path,
        id,
        store,
        prev,
    };
    j.admin(
        Event::RealmCreated,
        json!({"slug": "shop", "auth_host": "auth.example.com"}),
    );
    j.admin(
        Event::RealmApplied,
        applied(1, cfg(&["staff", "ops"], &[A, B], "g1")),
    );
    j.sql(&member(U1, true, &[1, 2], &["staff", "ops"]));
    j.sql(&member(U2, false, &[3], &[]));
    j
}

impl J {
    fn current(&self) -> PathBuf {
        self.jdir.join(format!("{}.jsonl", self.id))
    }

    fn add(&mut self, origin: Origin, event: Event, subject: Value) -> u64 {
        self.add_with(origin, event, subject, json!({}))
    }

    fn add_with(&mut self, origin: Origin, event: Event, subject: Value, details: Value) -> u64 {
        let actor = Actor::System.to_value();
        let l = JournalLine::seal(
            self.prev, NOW, origin, &self.id, event, subject, actor, details,
        )
        .unwrap();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.current())
            .unwrap();
        f.write_all(&l.to_line_bytes()).unwrap();
        self.prev = l.head();
        l.seq
    }

    fn admin(&mut self, event: Event, subject: Value) -> u64 {
        self.add(Origin::Admin, event, subject)
    }

    /// A `requires_apply` seal's marked skeleton `realm.applied`.
    fn skeleton(&mut self, rev: u64) -> u64 {
        let marker = json!({"configuration": "requires_apply"});
        let s = applied(rev, cfg(&[], &[], "g1"));
        self.add_with(Origin::Admin, Event::RealmApplied, s, marker)
    }

    fn front(&mut self, event: Event, subject: Value) -> u64 {
        self.add(Origin::Front, event, subject)
    }

    /// Sets the current file aside and starts a new one linked to it.
    fn reanchor(&mut self) {
        let name = superseded_name(&self.id, "20251220T000000Z");
        std::fs::rename(self.current(), self.jdir.join(&name)).unwrap();
        let link = json!({
            "superseded_file": name,
            "superseded_last_seq": self.prev.seq,
            "superseded_last_hash": nbm_store::witness::hex32(&self.prev.hash),
        });
        self.admin(Event::JournalStarted, link);
    }

    fn sql(&self, sql: &str) {
        Connection::open(&self.store_path)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    fn count(&self, sql: &str) -> i64 {
        let c = Connection::open(&self.store_path).unwrap();
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn history(&self) -> History {
        History::open(&self.jdir, &self.id).unwrap().unwrap()
    }

    fn run(&mut self, plan: &Plan) -> Result<Replayed, StoreError> {
        let h = self.history();
        self.store
            .write_tx(|tx| replay(Some(&h), plan, Some(tx)).map_err(StoreError::Refused))
    }

    fn replay(&mut self, start: Head, until: Option<u64>) -> Replayed {
        let plan = Plan {
            start: Some(start),
            until,
        };
        self.run(&plan).unwrap()
    }
}

#[test]
fn replays_reductions_after_start() {
    let mut j = j();
    let start = j.prev;
    j.admin(Event::UserDisabled, user(U1));
    j.front(Event::CredentialRemoved, cred(U2, 3));
    j.front(Event::RoleUnassigned, role(U1, "staff"));
    j.front(Event::RealmAdminRevoked, user(U1));
    j.admin(Event::UserReinvited, user(U1));
    let r = j.replay(start, None);
    let want = Counts {
        replayed: 5,
        users_disabled: 1,
        passkeys_removed: 3,
        ..Counts::default()
    };
    assert_eq!(r.counts, want);
    assert_eq!(
        j.count("SELECT COUNT(*) FROM users WHERE state = 'active'"),
        0
    );
    assert_eq!(j.count("SELECT COUNT(*) FROM credentials"), 0);
    assert_eq!(
        j.count("SELECT COUNT(*) FROM user_roles WHERE role = 'staff'"),
        0
    );
    assert_eq!(
        j.count("SELECT COUNT(*) FROM user_roles WHERE role = 'ops'"),
        1
    );
    let admin = format!("SELECT realm_admin FROM users WHERE user_id = '{U1}'");
    assert_eq!(j.count(&admin), 0);
    assert!(r.rejected_now.is_empty());
}

#[test]
fn undecodable_front_credential_id_is_skipped_and_later_entries_replay() {
    let mut j = j();
    let start = j.prev;
    // "AB" passes the journal's alphabet and length rule but is not canonical base64url.
    let odd = json!({"user_id": U1, "credential_id": "AB"});
    j.front(Event::CredentialRemoved, odd.clone());
    j.front(Event::CredentialAdded, odd);
    j.admin(Event::UserDisabled, user(U1));
    let r = j.replay(start, None);
    assert_eq!((r.counts.skipped, r.counts.replayed), (2, 1));
    assert_eq!(r.counts.users_disabled, 1);
    assert_eq!(j.count("SELECT COUNT(*) FROM credentials"), 3);
}

#[test]
fn undecodable_admin_credential_id_fails_closed() {
    let mut j = j();
    let start = j.prev;
    let odd = json!({"user_id": U1, "credential_id": "AB"});
    j.admin(Event::CredentialRemoved, odd);
    let plan = Plan {
        start: Some(start),
        until: None,
    };
    assert!(j.run(&plan).is_err());
}

#[test]
fn entries_at_or_before_start_not_replayed() {
    let mut j = j();
    j.admin(Event::UserDisabled, user(U1));
    let start = j.prev;
    j.admin(Event::KeysRotated, json!({"active_kid": "k".repeat(43)}));
    let r = j.replay(start, None);
    assert_eq!(r.counts.replayed, 1);
    assert_eq!(
        j.count("SELECT COUNT(*) FROM users WHERE state = 'active'"),
        1
    );
}

#[test]
fn start_not_in_history_refused() {
    let mut j = j();
    let bad = Head {
        seq: j.prev.seq,
        hash: [9; 32],
    };
    let plan = Plan {
        start: Some(bad),
        until: None,
    };
    let e = j.run(&plan).unwrap_err();
    assert!(e.to_string().contains("not in the journal"), "{e}");
}

#[test]
fn missing_subject_skipped_and_counted() {
    let mut j = j();
    let start = j.prev;
    j.admin(Event::UserDisabled, user(U9));
    j.front(Event::UserCreated, user(U8));
    j.front(Event::UserCreated, user(U1)); // in the store: not a join
    j.front(Event::CredentialAdded, cred(U1, 8));
    j.front(Event::CredentialAdded, cred(U1, 8)); // the same id once
    j.front(Event::CredentialAdded, cred(U1, 1)); // in the store
    j.front(Event::CredentialAdded, cred(U8, 9));
    // Its credential row never reached the store, so the removal is skipped too.
    j.front(Event::CredentialRemoved, cred(U8, 9));
    j.front(Event::CredentialAdded, cred(U8, 7));
    j.front(Event::UserReinvited, user(U8)); // U8 isn't in the store: skipped
    let r = j.replay(start, None);
    let want = Counts {
        replayed: 7,
        skipped: 3,
        users_joined: 1,
        passkeys_added: 1,
        ..Counts::default()
    };
    assert_eq!(r.counts, want);
}

/// The arrivals are counted in the store transaction's TEMP tables, a credential id by its
/// SHA-256, so a long id costs a fixed-size row and nothing in admin's own memory.
#[test]
fn arrivals_are_tracked_in_the_store_by_id_hash() {
    let mut j = j();
    let start = j.prev;
    let long = URL_SAFE_NO_PAD.encode([7u8; 1023]);
    j.front(
        Event::CredentialAdded,
        json!({"user_id": U8, "credential_id": long}),
    );
    j.front(Event::UserCreated, user(U8));
    let r = j.replay(start, None);
    assert_eq!((r.counts.users_joined, r.counts.passkeys_added), (1, 1));
    let held = j
        .store
        .read_tx(|tx| {
            let q = "SELECT max(length(id_sha256)), (SELECT COUNT(*) FROM temp.replay_joined) \
                     FROM temp.replay_added";
            tx.query_row(q, [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| StoreError::Tampered(e.to_string()))
        })
        .unwrap();
    assert_eq!(held, (32, 1));
}

#[test]
fn role_assigned_needs_role_in_working_config() {
    let mut j = j();
    let start = j.prev;
    j.front(Event::RoleAssigned, role(U2, "audit"));
    j.admin(
        Event::RealmApplied,
        applied(2, cfg(&["staff", "ops", "audit"], &[A, B], "g1")),
    );
    j.front(Event::RoleAssigned, role(U2, "audit"));
    let r = j.replay(start, None);
    assert_eq!((r.counts.replayed, r.counts.skipped), (2, 1));
    let q = format!("SELECT COUNT(*) FROM user_roles WHERE user_id = '{U2}' AND role = 'audit'");
    assert_eq!(j.count(&q), 1);
}

#[test]
fn realm_applied_drops_removed_roles_and_counts_clients() {
    let mut j = j();
    let start = j.prev;
    let last = cfg(&["ops"], &[A], "g2");
    j.admin(Event::RealmApplied, applied(2, last.clone()));
    let r = j.replay(start, None);
    assert_eq!(
        j.count("SELECT COUNT(*) FROM user_roles WHERE role = 'staff'"),
        0
    );
    assert_eq!(
        j.count("SELECT COUNT(*) FROM user_roles WHERE role = 'ops'"),
        1
    );
    assert_eq!(r.counts.clients_removed, 1, "the gate client doesn't count");
    assert_eq!(r.final_config, Some(last));
}

#[test]
fn cut_rejects_only_front_grants() {
    let mut j = j();
    let start = j.prev;
    let before_cut = j.front(Event::RoleAssigned, role(U2, "ops"));
    let a = j.front(Event::RoleAssigned, role(U2, "staff"));
    let b = j.front(Event::UserEnabled, user(U2));
    let c = j.front(Event::UserEnabled, user(U9)); // rejected before the subject is looked at
    j.front(Event::CredentialRemoved, cred(U1, 1));
    j.admin(Event::UserEnabled, user(U2));
    let r = j.replay(start, Some(before_cut));
    assert_eq!(r.rejected_now, vec![a, b, c]);
    assert_eq!(
        (r.counts.rejected, r.counts.replayed, r.counts.skipped),
        (3, 3, 0)
    );
    let roles = format!("SELECT COUNT(*) FROM user_roles WHERE user_id = '{U2}'");
    assert_eq!(j.count(&roles), 1);
    assert_eq!(
        j.count("SELECT COUNT(*) FROM users WHERE state = 'active'"),
        2
    );
    assert_eq!(j.count("SELECT COUNT(*) FROM credentials"), 2);
}

#[test]
fn earlier_rejections_skipped() {
    let mut j = j();
    let start = j.prev;
    let granted = j.front(Event::RoleAssigned, role(U2, "staff"));
    j.admin(
        Event::JournalRejected,
        json!({"after_seq": start.seq, "rejected": [granted]}),
    );
    let r = j.replay(start, None);
    assert_eq!((r.counts.skipped, r.counts.replayed), (1, 1));
    let q = format!("SELECT COUNT(*) FROM user_roles WHERE user_id = '{U2}'");
    assert_eq!(j.count(&q), 0);
    assert!(r.rejected_now.is_empty());
}

#[test]
fn replay_is_idempotent() {
    let mut j = j();
    let start = j.prev;
    j.admin(Event::UserDisabled, user(U1));
    j.front(Event::CredentialRemoved, cred(U1, 2));
    j.admin(Event::RealmApplied, applied(2, cfg(&["ops"], &[A], "g1")));
    j.admin(Event::UserEnabled, user(U2));
    j.replay(start, None);
    let once = StoreSnapshot::take(&j.store_path);
    j.replay(start, None);
    assert_eq!(StoreSnapshot::take(&j.store_path), once);
}

#[test]
fn unknown_start_replays_nothing_and_takes_last_applied() {
    let mut j = j();
    j.admin(Event::UserDisabled, user(U1));
    let last = cfg(&["ops"], &[A], "g1");
    j.admin(Event::RealmApplied, applied(2, last.clone()));
    let plan = Plan {
        start: None,
        until: None,
    };
    let r = j.run(&plan).unwrap();
    assert_eq!(r.counts, Counts::default());
    assert_eq!((r.final_config, r.max_revision), (Some(last), 2));
    assert_eq!(
        j.count("SELECT COUNT(*) FROM users WHERE state = 'active'"),
        1
    );
    assert_eq!(j.count("SELECT COUNT(*) FROM user_roles"), 2);
}

#[test]
fn reads_through_superseded_file() {
    let mut j = j();
    let start = j.prev;
    j.admin(Event::UserDisabled, user(U1));
    j.reanchor();
    j.admin(Event::UserEnabled, user(U1));
    j.front(Event::RealmAdminRevoked, user(U1));
    let r = j.replay(start, None);
    assert_eq!(r.counts.replayed, 4);
    let q = format!("SELECT COUNT(*) FROM users WHERE user_id = '{U1}' AND state = 'active' AND realm_admin = 0");
    assert_eq!(j.count(&q), 1);
}

#[test]
fn revision_is_one_more_than_highest_applied() {
    let mut j = j();
    let start = j.prev;
    j.admin(Event::RealmApplied, applied(3, cfg(&["ops"], &[A], "g1")));
    j.reanchor();
    let last = cfg(&[], &[], "g1");
    j.admin(Event::RealmApplied, applied(4, last.clone()));
    j.admin(Event::UserDisabled, user(U1));
    let r = j.replay(start, None);
    assert_eq!(r.max_revision, 4);
    // Journal-only: the same configuration and revision, no store counts.
    let plan = Plan {
        start: Some(start),
        until: None,
    };
    let dry = replay(Some(&j.history()), &plan, None).unwrap();
    assert_eq!((dry.max_revision, dry.final_config), (4, Some(last)));
    assert_eq!(
        (dry.counts.users_disabled, dry.counts.clients_removed),
        (0, 2)
    );
}

#[test]
fn dropped_role_assignment_never_comes_back() {
    let mut j = j();
    let start = j.prev;
    let with = || cfg(&["staff", "ops", "audit"], &[A, B], "g1");
    j.admin(Event::RealmApplied, applied(2, with()));
    j.front(Event::RoleAssigned, role(U2, "audit"));
    j.front(Event::RoleUnassigned, role(U2, "audit"));
    j.front(Event::RoleAssigned, role(U2, "audit"));
    j.admin(
        Event::RealmApplied,
        applied(3, cfg(&["staff", "ops"], &[A, B], "g1")),
    );
    j.front(Event::RoleAssigned, role(U2, "audit")); // the role is gone: skipped
    j.admin(Event::RealmApplied, applied(4, with()));
    let r = j.replay(start, None);
    assert_eq!((r.counts.replayed, r.counts.skipped), (6, 1));
    assert_eq!(
        j.count("SELECT COUNT(*) FROM user_roles WHERE role = 'audit'"),
        0
    );
}

#[test]
fn earlier_rejection_after_the_cut_is_skipped_not_rejected_again() {
    let mut j = j();
    let start = j.prev;
    let granted = j.front(Event::RoleAssigned, role(U2, "staff"));
    j.admin(
        Event::JournalRejected,
        json!({"after_seq": start.seq, "rejected": [granted]}),
    );
    let r = j.replay(start, Some(start.seq));
    assert_eq!((r.counts.skipped, r.counts.rejected), (1, 0));
    assert!(r.rejected_now.is_empty());
}

#[test]
fn corrupt_line_mid_walk_leaves_store_unchanged() {
    let mut j = j();
    let start = j.prev;
    j.admin(Event::UserDisabled, user(U1));
    j.front(Event::CredentialRemoved, cred(U1, 1));
    let h = j.history();
    let before = StoreSnapshot::take(&j.store_path);
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(j.current())
        .unwrap();
    f.write_all(b"not a journal line\n").unwrap();
    let plan = Plan {
        start: Some(start),
        until: None,
    };
    let got = j
        .store
        .write_tx(|tx| replay(Some(&h), &plan, Some(tx)).map_err(StoreError::Refused));
    assert!(got.is_err());
    assert_eq!(StoreSnapshot::take(&j.store_path), before);
}

/// A marked skeleton `realm.applied` reads as no configuration, whether it is at or
/// before the start or walked after it; its revision still counts.
#[test]
fn marked_skeleton_reads_as_requires_apply() {
    let mut j = j();
    let start = j.prev;
    j.skeleton(2);
    assert_eq!(j.replay(start, None).final_config, None);
    let start = j.prev;
    let r = j.replay(start, None);
    assert_eq!((r.final_config, r.max_revision), (None, 2));
    let plan = Plan {
        start: None,
        until: None,
    };
    assert_eq!(j.run(&plan).unwrap().final_config, None);
}

/// Walking a marked skeleton keeps role assignments, as its seal did
/// (contract §9.3 step 8).
#[test]
fn marked_skeleton_keeps_role_assignments() {
    let mut j = j();
    let start = j.prev;
    j.skeleton(2);
    j.replay(start, None);
    assert_eq!(j.count("SELECT COUNT(*) FROM user_roles"), 2);
}

/// The control plane's `realm.apply` after a marked skeleton ends it: `journal`.
#[test]
fn real_apply_after_marked_skeleton_is_journal() {
    let mut j = j();
    let start = j.prev;
    j.skeleton(2);
    let real = cfg(&["ops"], &[A], "g1");
    j.admin(Event::RealmApplied, applied(3, real.clone()));
    assert_eq!(j.replay(start, None).final_config, Some(real.clone()));
    let plan = Plan {
        start: None,
        until: None,
    };
    let r = j.run(&plan).unwrap();
    assert_eq!((r.final_config, r.max_revision), (Some(real), 3));
}

/// A role a replayed `realm.applied` creates starts with no holders, as the live apply's
/// commit left it; later `role.assigned` lines give it holders again.
#[test]
fn a_role_a_replayed_apply_creates_starts_with_no_holders() {
    let mut j = j();
    j.sql(&format!("INSERT INTO user_roles VALUES ('{U2}', 'audit');"));
    let start = j.prev;
    j.admin(
        Event::RealmApplied,
        applied(2, cfg(&["staff", "ops", "audit"], &[A, B], "g1")),
    );
    let audit = "SELECT COUNT(*) FROM user_roles WHERE role = 'audit'";
    j.replay(start, None);
    assert_eq!(j.count(audit), 0);
    j.front(Event::RoleAssigned, role(U1, "audit"));
    j.replay(start, None);
    assert_eq!(j.count(audit), 1);
    assert_eq!(
        j.count("SELECT COUNT(*) FROM user_roles WHERE role = 'staff'"),
        1,
        "roles the line keeps keep their holders"
    );
}

/// An earlier cut skips every `front`-origin access-granting entry inside its window, listed
/// or not; entries after its `journal.rejected` line, and `admin`'s own, replay.
#[test]
fn an_earlier_cut_skips_unlisted_grants_inside_its_window() {
    let mut j = j();
    let start = j.prev;
    j.front(Event::RoleAssigned, role(U2, "staff"));
    j.front(Event::UserEnabled, user(U2));
    j.admin(Event::UserDisabled, user(U1));
    j.admin(
        Event::JournalRejected,
        json!({"after_seq": start.seq, "rejected": []}),
    );
    j.front(Event::RoleAssigned, role(U2, "ops"));
    let r = j.replay(start, None);
    assert_eq!((r.counts.skipped, r.counts.replayed), (2, 3));
    let roles = format!("SELECT role FROM user_roles WHERE user_id = '{U2}'");
    assert_eq!(
        Connection::open(&j.store_path)
            .unwrap()
            .query_row(&roles, [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ops"
    );
    assert_eq!(
        j.count("SELECT COUNT(*) FROM users WHERE state = 'active'"),
        0
    );
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! While the realm's journal is held, staged detection-only events are counted rather than
//! journaled one by one; events with a replay effect are journaled as usual.
mod common;

use common::*;
use nbm_journal::JournalFile;
use serde_json::{json, Value};

const SID: &str = "01jf5500000000000000000001";
const GID: &str = "01jf5500000000000000000002";

fn session_ended(n: u8) -> Value {
    json!({"event": "session.ended",
           "subject": {"user_id": SID, "sid": format!("01jf55000000000000000001{n:02}")},
           "claimed_at": 1, "claimed_actor": {"kind": "user", "id": SID}})
}

fn family_revoked() -> Value {
    json!({"event": "family.revoked", "subject": {"gid": GID, "reason": "revoked"},
           "claimed_at": 1, "claimed_actor": {"kind": "system"}})
}

fn stage_mix(store: &mut nbm_store::Store) {
    for n in 0..3 {
        stage(store, &session_ended(n));
    }
    stage(store, &family_revoked());
    stage(store, &role_assigned());
}

fn events(lines: &[Value]) -> Vec<&str> {
    lines.iter().map(|l| l["event"].as_str().unwrap()).collect()
}

#[test]
fn detection_only_events_are_counted_while_the_filesystem_is_low() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    std::fs::write(env.witness.join("journal-space-low"), b"").unwrap();
    stage_mix(&mut store);
    flush(&env, &mut jf, &mut store, NOW);
    let lines = read_lines(&env.journal);
    assert_eq!(
        events(&lines[2..]),
        ["role.assigned", "journal.refused"],
        "one counted line instead of four"
    );
    assert_eq!(
        lines[3]["subject"],
        json!({"count": 4, "reasons": {"held_family_revoked": 1, "held_session_ended": 3}})
    );
    assert_eq!(outbox_len(&mut store), 0);
    // Counting while held is not a refusal of malformed rows.
    let s = JournalFile::summarise(&env.journal).unwrap();
    assert_eq!(s.last_refused_at, None);
}

#[test]
fn detection_only_events_are_counted_while_the_realm_is_over_its_quota() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let marker = nbm_store::witness::witness_journal_full_path(&env.witness, &env.rid);
    std::fs::write(marker, b"").unwrap();
    stage_mix(&mut store);
    flush(&env, &mut jf, &mut store, NOW);
    let lines = read_lines(&env.journal);
    assert_eq!(events(&lines[2..]), ["role.assigned", "journal.refused"]);
}

#[test]
fn every_event_is_journaled_while_the_journal_is_not_held() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    stage_mix(&mut store);
    flush(&env, &mut jf, &mut store, NOW);
    let lines = read_lines(&env.journal);
    assert_eq!(
        events(&lines[2..]),
        [
            "session.ended",
            "session.ended",
            "session.ended",
            "family.revoked",
            "role.assigned"
        ]
    );
}

fn low(env: &Env) {
    std::fs::write(env.witness.join("journal-space-low"), b"").unwrap();
}

fn coalescing(env: &Env, jf: &mut JournalFile, store: &mut nbm_store::Store, now: i64) {
    let clock = FixedClock(now);
    nbm_journal::flush_coalescing(&mut ctx(env, jf, &clock), store).unwrap();
}

/// While held, the flusher's flush whose rows would all be counted leaves them staged until
/// the newest line is a minute old; one count line then covers the whole interval. Any other
/// flush journals them at once.
#[test]
fn counted_only_flushes_wait_for_the_interval_while_held() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    low(&env);
    let before = read_lines(&env.journal).len();
    stage(&mut store, &session_ended(0));
    coalescing(&env, &mut jf, &mut store, NOW);
    stage(&mut store, &session_ended(1));
    coalescing(&env, &mut jf, &mut store, NOW + 30);
    assert_eq!(
        read_lines(&env.journal).len(),
        before,
        "nothing journaled yet"
    );
    assert_eq!(outbox_len(&mut store), 2);
    coalescing(&env, &mut jf, &mut store, NOW + 60);
    let lines = read_lines(&env.journal);
    assert_eq!(events(&lines[before..]), ["journal.refused"]);
    assert_eq!(lines[before]["subject"]["count"], 2);
    assert_eq!(outbox_len(&mut store), 0);
    // An event with a replay effect is journaled at once, with the counts beside it.
    stage(&mut store, &session_ended(2));
    stage(&mut store, &role_assigned());
    coalescing(&env, &mut jf, &mut store, NOW + 61);
    let lines = read_lines(&env.journal);
    assert_eq!(
        events(&lines[before + 1..]),
        ["role.assigned", "journal.refused"]
    );
    // A flush other than the flusher's does not wait.
    stage(&mut store, &session_ended(3));
    flush(&env, &mut jf, &mut store, NOW + 62);
    assert_eq!(outbox_len(&mut store), 0);
}

fn reinvited(user: &str) -> Value {
    json!({"event": "user.reinvited", "subject": {"user_id": user},
           "claimed_at": 1, "claimed_actor": {"kind": "user", "id": SID}})
}

fn credential_added(user: &str) -> Value {
    json!({"event": "credential.added",
           "subject": {"user_id": user, "credential_id": "AQID"},
           "claimed_at": 1, "claimed_actor": {"kind": "user", "id": user}})
}

/// While held, a repeated `user.reinvited` of one member in a commit is counted, unless a
/// passkey was added for them in between; another member's is journaled.
#[test]
fn repeated_reinvites_of_one_member_are_counted_while_held() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    low(&env);
    let before = read_lines(&env.journal).len();
    let other = "01jf5500000000000000000009";
    for v in [
        reinvited(UID),
        reinvited(UID),
        reinvited(other),
        credential_added(UID),
        reinvited(UID),
        reinvited(UID),
    ] {
        stage(&mut store, &v);
    }
    flush(&env, &mut jf, &mut store, NOW);
    let lines = read_lines(&env.journal);
    assert_eq!(
        events(&lines[before..]),
        [
            "user.reinvited",
            "user.reinvited",
            "credential.added",
            "user.reinvited",
            "journal.refused"
        ]
    );
    assert_eq!(
        lines.last().unwrap()["subject"],
        json!({"count": 2, "reasons": {"held_user_reinvited": 2}})
    );
    // Not held: every one is journaled.
    std::fs::remove_file(env.witness.join("journal-space-low")).unwrap();
    stage(&mut store, &reinvited(UID));
    stage(&mut store, &reinvited(UID));
    flush(&env, &mut jf, &mut store, NOW + 1);
    let lines = read_lines(&env.journal);
    assert_eq!(
        events(&lines[lines.len() - 2..]),
        ["user.reinvited", "user.reinvited"]
    );
}

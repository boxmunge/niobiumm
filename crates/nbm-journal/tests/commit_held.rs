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

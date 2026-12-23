#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! A commit holds a bounded share of the outbox; a larger outbox is journaled in several
//! commits, in staging order, before any op's own lines.
mod common;

use common::*;
use nbm_journal::{
    commit, commit_commuting, read_intent, write_intent, Event, IntentExtra, IntentRecord,
    JournalFile, OpCommit, OUTBOX_BATCH, OUTBOX_BATCH_BYTES,
};
use nbm_store::{outbox, Store};
use serde_json::{json, Value};
use std::cell::Cell;

/// The row-count bound one commit must respect.
const ROWS_PER_COMMIT: usize = 256;

fn stage_many(store: &mut Store, rows: &[Value]) {
    let bytes: Vec<Vec<u8>> = rows
        .iter()
        .map(|v| serde_json::to_vec(v).unwrap())
        .collect();
    store
        .write_tx(|tx| {
            for b in &bytes {
                outbox::stage(tx, b)?;
            }
            Ok(())
        })
        .unwrap();
}

fn role(n: usize) -> Value {
    json!({
        "event": "role.assigned",
        "subject": {"user_id": UID, "role": format!("r{n}")},
        "claimed_at": 1_766_140_799,
        "claimed_actor": {"kind": "user", "id": UID}
    })
}

fn big_credential(n: usize) -> Value {
    let id = format!("{n:08}{}", "A".repeat(1352));
    json!({
        "event": "credential.added",
        "subject": {"user_id": UID, "credential_id": id},
        "claimed_at": 1_766_140_799,
        "claimed_actor": {"kind": "user", "id": UID}
    })
}

fn none(_: &rusqlite::Transaction) -> Result<(), nbm_store::StoreError> {
    Ok(())
}

fn op_with_hook<'a>(hook: &'a dyn Fn() -> Result<(), nbm_types::NbmError>) -> OpCommit<'a> {
    OpCommit {
        name: "keys.rotate",
        store_effects: &none,
        admin_lines: vec![(
            Event::KeysRotated,
            json!({"active_kid": "k".repeat(43)}),
            json!({}),
        )],
        intent_extra: IntentExtra::default(),
        after_intent: Some(hook),
        finalise: false,
        lines_from_effects: None,
    }
}

#[test]
fn batch_bounds_are_small() {
    assert_eq!(OUTBOX_BATCH, ROWS_PER_COMMIT);
    assert_eq!(OUTBOX_BATCH_BYTES, 256 * 1024);
}

#[test]
fn a_flush_journals_an_outbox_larger_than_one_batch() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let n = 3 * ROWS_PER_COMMIT + 5;
    stage_many(&mut store, &(0..n).map(role).collect::<Vec<_>>());
    let head = flush(&env, &mut jf, &mut store, NOW);
    assert_eq!(head.seq, 2 + u64::try_from(n).unwrap());
    assert_eq!(outbox_len(&mut store), 0);
    let lines = read_lines(&env.journal);
    for (i, l) in lines[2..].iter().enumerate() {
        assert_eq!(l["subject"]["role"], format!("r{i}"), "staging order kept");
    }
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
}

#[test]
fn an_op_commit_holds_one_batch_and_follows_every_earlier_row() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let n = 2 * ROWS_PER_COMMIT + 3;
    stage_many(&mut store, &(0..n).map(role).collect::<Vec<_>>());
    let seen = Cell::new(0_usize);
    let hook = || {
        let i = read_intent(&env.witness, &env.rid).unwrap().unwrap();
        assert!(
            i.staging_ids.len() <= ROWS_PER_COMMIT,
            "{}",
            i.staging_ids.len()
        );
        seen.set(i.staging_ids.len());
        Ok(())
    };
    let clock = FixedClock(NOW);
    let head = commit(
        &mut ctx(&env, &mut jf, &clock),
        &mut store,
        Some(op_with_hook(&hook)),
    )
    .unwrap();
    assert!(seen.get() > 0);
    assert_eq!(head.seq, 3 + u64::try_from(n).unwrap());
    let lines = read_lines(&env.journal);
    assert_eq!(lines.last().unwrap()["event"], "keys.rotated");
    for (i, l) in lines[2..lines.len() - 1].iter().enumerate() {
        assert_eq!(l["subject"]["role"], format!("r{i}"));
    }
    assert_eq!(outbox_len(&mut store), 0);
}

#[test]
fn a_commit_holds_at_most_the_byte_budget_of_staged_rows() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let rows: Vec<Value> = (0..200).map(big_credential).collect();
    let row_len = serde_json::to_vec(&rows[0]).unwrap().len();
    assert!(200 * row_len > OUTBOX_BATCH_BYTES);
    stage_many(&mut store, &rows);
    let hook = || {
        let i = read_intent(&env.witness, &env.rid).unwrap().unwrap();
        assert!(i.staging_ids.len() * row_len <= OUTBOX_BATCH_BYTES);
        Ok(())
    };
    let clock = FixedClock(NOW);
    let head = commit(
        &mut ctx(&env, &mut jf, &clock),
        &mut store,
        Some(op_with_hook(&hook)),
    )
    .unwrap();
    assert_eq!(head.seq, 2 + 200 + 1);
}

#[test]
fn a_line_longer_than_readers_accept_is_never_written() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let clock = FixedClock(NOW);
    let config = json!({"roles": [], "pad": "x".repeat(4 * 1024 * 1024 + 1)});
    let op = OpCommit {
        name: "realm.apply",
        store_effects: &none,
        admin_lines: vec![(
            Event::RealmApplied,
            json!({"revision": 2, "config": config}),
            json!({}),
        )],
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    assert!(commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).is_err());
    assert_eq!(jf.head().seq, 2);
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
    assert_eq!(JournalFile::verify_chain(&env.journal).unwrap().seq, 2);
}

#[test]
fn an_op_with_its_own_open_intent_and_a_large_outbox_is_refused_untouched() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let n = ROWS_PER_COMMIT + 1;
    stage_many(&mut store, &(0..n).map(role).collect::<Vec<_>>());
    let open = own_open_intent(&jf);
    write_intent(&env.witness, &env.rid, &open).unwrap();
    let hook = || Ok(());
    let clock = FixedClock(NOW);
    let err = commit(
        &mut ctx(&env, &mut jf, &clock),
        &mut store,
        Some(op_with_hook(&hook)),
    )
    .unwrap_err();
    assert!(err.message.contains("staged events"), "{}", err.message);
    assert_eq!(jf.head().seq, 2);
    assert_eq!(read_intent(&env.witness, &env.rid).unwrap(), Some(open));
    assert_eq!(outbox_len(&mut store), n);
}

fn own_open_intent(jf: &JournalFile) -> IntentRecord {
    IntentRecord {
        op: "keys.rotate".into(),
        args_redacted: json!({}),
        target_config: None,
        head_before: jf.head(),
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: "intent".into(),
        kids: Vec::new(),
        rows: None,
    }
}

#[test]
fn a_key_change_with_its_own_open_intent_commits_over_a_large_outbox() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let n = 2 * ROWS_PER_COMMIT + 3;
    stage_many(&mut store, &(0..n).map(role).collect::<Vec<_>>());
    write_intent(&env.witness, &env.rid, &own_open_intent(&jf)).unwrap();
    let hook = || Ok(());
    let clock = FixedClock(NOW);
    let head = commit_commuting(
        &mut ctx(&env, &mut jf, &clock),
        &mut store,
        op_with_hook(&hook),
    )
    .unwrap();
    // One batch ahead of the op's line; the rest waits for the next flush, in order.
    assert_eq!(head.seq, 2 + u64::try_from(ROWS_PER_COMMIT).unwrap() + 1);
    assert_eq!(
        read_lines(&env.journal).last().unwrap()["event"],
        "keys.rotated"
    );
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
    assert_eq!(outbox_len(&mut store), n - ROWS_PER_COMMIT);
    flush(&env, &mut jf, &mut store, NOW);
    assert_eq!(outbox_len(&mut store), 0);
    let lines = read_lines(&env.journal);
    let roles: Vec<&Value> = lines[2..]
        .iter()
        .filter(|l| l["event"] == "role.assigned")
        .map(|l| &l["subject"]["role"])
        .collect();
    assert_eq!(roles.len(), n);
    for (i, r) in roles.iter().enumerate() {
        assert_eq!(**r, format!("r{i}"));
    }
}

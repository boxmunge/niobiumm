#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;

use common::*;
use nbm_journal::{
    commit, read_head, read_intent, write_intent, Event, IntentExtra, IntentRecord, JournalFile,
    OpCommit,
};
use nbm_store::{meta, Head};
use serde_json::json;

#[test]
fn commit_numbers_from_file_head_not_store() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let file_head = jf.head();
    assert_eq!(file_head.seq, 2);
    // Forge the store's journal head the way a compromised front could.
    let forged = Head {
        seq: 999,
        hash: [9; 32],
    };
    store
        .write_tx(|tx| meta::set_journal_head(tx, forged))
        .unwrap();
    stage(&mut store, &role_assigned());

    let head = flush(&env, &mut jf, &mut store, NOW);
    assert_eq!(head.seq, 3, "numbered from the file's head + 1");
    let lines = read_lines(&env.journal);
    assert_eq!(lines[2]["seq"], 3);
    assert_eq!(
        lines[2]["prev"], lines[1]["hash"],
        "chained from the file's head, not the store's"
    );
    // The commit rewrites the store's head from the file.
    assert_eq!(store_head(&mut store), head);
    assert_eq!(read_head(&env.witness, &env.rid).unwrap(), Some(head));
    assert_eq!(JournalFile::verify_chain(&env.journal).unwrap(), head);
}

#[test]
fn commit_refused_rows_journaled_and_realm_stays_ready() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let gen = nbm_journal::witness_gen_path(&env.witness, &env.rid);
    nbm_journal::write_gen(&env.witness, &env.rid, [7; 32]).unwrap();

    stage(&mut store, &role_assigned());
    stage_raw(&mut store, b"{not json");
    stage(
        &mut store,
        &json!({"event": "realm.applied", "subject": {"revision": 99, "config": {}},
                "claimed_at": 1, "claimed_actor": {"kind": "system"}}),
    );
    stage(
        &mut store,
        &json!({"event": "journal.rejected", "subject": {"after_seq": 1, "rejected": [2]},
                "claimed_at": 1, "claimed_actor": {"kind": "system"}}),
    );
    stage_raw(&mut store, &vec![b' '; 5000]);
    stage(&mut store, &role_assigned());

    let head = flush(&env, &mut jf, &mut store, NOW);
    let lines = read_lines(&env.journal);
    assert_eq!(head.seq, 5);
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[2]["event"], "role.assigned");
    assert_eq!(lines[3]["event"], "role.assigned");
    assert_eq!(lines[4]["event"], "journal.refused");
    assert_eq!(lines[4]["origin"], "admin");
    assert_eq!(
        lines[4]["subject"],
        json!({"count": 4, "reasons": {"admin_only_event": 2, "bad_json": 1, "too_large": 1}})
    );
    assert_eq!(outbox_len(&mut store), 0, "refused rows are discarded");
    // The realm stays ready: the generation witness is untouched and commits go on.
    assert_eq!(std::fs::read_to_string(&gen).unwrap(), "07".repeat(32));
    stage(&mut store, &role_assigned());
    assert_eq!(flush(&env, &mut jf, &mut store, NOW).seq, 6);
}

#[test]
fn commit_stamps_admin_clock_and_origin() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    stage(&mut store, &role_assigned());
    flush(&env, &mut jf, &mut store, NOW + 500);
    let lines = read_lines(&env.journal);
    let l = &lines[2];
    assert_eq!(l["at"], NOW + 500);
    assert_eq!(l["origin"], "front");
    assert_eq!(l["actor"], json!({"kind": "front"}));
    assert_eq!(
        l["details"],
        json!({"claimed": {"at": 1_766_140_799, "actor": {"kind": "user", "id": UID}}})
    );
    assert_eq!(l["subject"], json!({"user_id": UID, "role": "member"}));
    // Admin's own lines carry the socket actor.
    assert_eq!(lines[0]["origin"], "admin");
    assert_eq!(
        lines[0]["actor"],
        json!({"kind": "admin_socket", "id": "operator:test"})
    );
}

#[test]
fn op_lines_follow_front_lines_and_effects_share_the_transaction() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    stage(&mut store, &role_assigned());
    let clock = FixedClock(NOW);
    let effects = |tx: &rusqlite::Transaction| {
        tx.execute("UPDATE config_copy SET revision = 2", [])
            .map(|_| ())
            .map_err(|e| nbm_store::StoreError::Migration(e.to_string()))
    };
    let op = OpCommit {
        name: "keys.rotate",
        store_effects: &effects,
        admin_lines: vec![(
            Event::KeysRotated,
            json!({"active_kid": "k".repeat(43)}),
            json!({}),
        )],
        intent_extra: IntentExtra {
            kids: vec!["k".repeat(43)],
            ..IntentExtra::default()
        },
        after_intent: Some(&|| {
            let i = read_intent(&env.witness, &env.rid).unwrap().unwrap();
            assert_eq!(i.op, "keys.rotate");
            assert_eq!(i.lines.len(), 2);
            assert_eq!(i.staging_ids.len(), 1);
            assert_eq!(i.kids, vec!["k".repeat(43)]);
            assert_eq!(i.head_before.seq, 2);
            assert_eq!(i.step, "lines_built");
            Ok(())
        }),
        finalise: false,
        lines_from_effects: None,
    };
    let head = commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap();
    assert_eq!(head.seq, 4);
    let lines = read_lines(&env.journal);
    assert_eq!(lines[2]["origin"], "front");
    assert_eq!(lines[3]["event"], "keys.rotated");
    let rev: i64 = store
        .write_tx(|tx| {
            tx.query_row("SELECT revision FROM config_copy", [], |r| r.get(0))
                .map_err(|e| nbm_store::StoreError::Migration(e.to_string()))
        })
        .unwrap();
    assert_eq!(rev, 2);
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
}

#[test]
fn admin_line_with_bad_subject_fails_before_any_effect() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let clock = FixedClock(NOW);
    let none = |_: &rusqlite::Transaction| Ok(());
    let op = OpCommit {
        name: "keys.rotate",
        store_effects: &none,
        admin_lines: vec![(Event::KeysRotated, json!({"kid": "x"}), json!({}))],
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    assert!(commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).is_err());
    assert_eq!(jf.head().seq, 2);
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
}

#[test]
fn commit_refuses_while_an_unrecovered_intent_is_open() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let stale = IntentRecord {
        op: "member.disable".into(),
        args_redacted: json!({}),
        target_config: None,
        head_before: jf.head(),
        lines: vec![],
        staging_ids: vec![],
        step: "lines_built".into(),
        kids: vec![],
        rows: None,
    };
    write_intent(&env.witness, &env.rid, &stale).unwrap();
    stage(&mut store, &role_assigned());
    let clock = FixedClock(NOW);
    let err = commit(&mut ctx(&env, &mut jf, &clock), &mut store, None).unwrap_err();
    assert!(err.message.contains("member.disable"), "{err}");
    assert_eq!(outbox_len(&mut store), 1);
    assert_eq!(jf.head().seq, 2);
}

#[test]
fn empty_flush_writes_no_line_but_restores_store_head() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let before = std::fs::read(&env.journal).unwrap();
    store
        .write_tx(|tx| {
            meta::set_journal_head(
                tx,
                Head {
                    seq: 999,
                    hash: [9; 32],
                },
            )
        })
        .unwrap();
    let head = flush(&env, &mut jf, &mut store, NOW);
    assert_eq!(head, jf.head());
    assert_eq!(std::fs::read(&env.journal).unwrap(), before);
    assert_eq!(store_head(&mut store), head);
}

#[cfg(feature = "test-hooks")]
mod faults {
    use super::*;
    use std::process::Command;

    const CHILD_DIR: &str = "NBM_JOURNAL_TEST_CHILD_DIR";
    const CHILD_OP: &str = "NBM_JOURNAL_TEST_CHILD_OP";

    /// Runs only as the child of `fault_after_append_leaves_intent_and_lines`.
    #[test]
    fn fault_child() {
        let Some(dir) = std::env::var_os(CHILD_DIR) else {
            return;
        };
        let env = Env::in_existing(std::path::PathBuf::from(dir));
        let mut store = env.open_store();
        let mut jf = JournalFile::open(&env.journal).unwrap();
        if std::env::var_os(CHILD_OP).is_none() {
            flush(&env, &mut jf, &mut store, NOW);
            return;
        }
        let clock = FixedClock(NOW);
        let none = |_: &rusqlite::Transaction| Ok(());
        let op = OpCommit {
            name: "keys.rotate",
            store_effects: &none,
            admin_lines: vec![(
                Event::KeysRotated,
                json!({"active_kid": "k".repeat(43)}),
                json!({}),
            )],
            intent_extra: IntentExtra::default(),
            after_intent: Some(&|| Ok(())),
            finalise: false,
            lines_from_effects: None,
        };
        commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap();
    }

    #[test]
    fn effects_done_recorded_after_the_hook() {
        let env = Env::new();
        let (jf, store) = env.create_realm();
        drop(jf);
        drop(store);
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["faults::fault_child", "--exact", "--test-threads=1"])
            .env(CHILD_DIR, &env.root)
            .env(CHILD_OP, "1")
            .env("NBM_FAULT", "commit.appended")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        let i = read_intent(&env.witness, &env.rid).unwrap().unwrap();
        assert_eq!(i.op, "keys.rotate");
        assert_eq!(i.step, "effects_done");
    }

    #[test]
    fn fault_after_append_leaves_intent_and_lines() {
        for point in nbm_journal::fault::COMMIT_POINTS {
            let env = Env::new();
            let (jf, mut store) = env.create_realm();
            let before = jf.head();
            drop(jf);
            stage(&mut store, &role_assigned());
            drop(store);

            let status = Command::new(std::env::current_exe().unwrap())
                .args(["faults::fault_child", "--exact", "--test-threads=1"])
                .env(CHILD_DIR, &env.root)
                .env("NBM_FAULT", point)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(!status.success(), "{point}: the child must abort");

            let intent = read_intent(&env.witness, &env.rid).unwrap();
            let file_head = JournalFile::verify_chain(&env.journal).unwrap();
            let mut store = env.open_store();
            match *point {
                "commit.intent_written" => {
                    let i = intent.unwrap();
                    assert_eq!(i.head_before, before);
                    assert_eq!(file_head, before);
                    assert_eq!(store_head(&mut store), before);
                    assert_eq!(outbox_len(&mut store), 1);
                }
                "commit.appended" => {
                    let i = intent.unwrap();
                    assert_eq!(file_head, i.lines.last().unwrap().head());
                    assert_eq!(store_head(&mut store), before);
                    assert_eq!(outbox_len(&mut store), 1);
                    // Recovery's tail step is a no-op here: never doubles a line.
                    let mut jf = JournalFile::open(&env.journal).unwrap();
                    jf.reconcile_tail(&i.lines).unwrap();
                    assert_eq!(jf.head(), file_head);
                }
                "commit.store_committed" => {
                    assert!(intent.is_some());
                    assert_eq!(store_head(&mut store), file_head);
                    assert_eq!(outbox_len(&mut store), 0);
                    assert_eq!(read_head(&env.witness, &env.rid).unwrap(), Some(before));
                }
                "commit.witness_written" => {
                    assert!(intent.is_some());
                    assert_eq!(read_head(&env.witness, &env.rid).unwrap(), Some(file_head));
                }
                other => panic!("untested fault point {other}"),
            }
        }
    }
}

#[test]
fn intent_round_trips_and_rejects_lines_that_do_not_chain() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let line = |prev| {
        nbm_journal::JournalLine::seal(
            prev,
            NOW,
            nbm_journal::Origin::Admin,
            &env.rid,
            Event::KeysRotated,
            json!({"active_kid": "k".repeat(43)}),
            json!({"kind": "system"}),
            json!({}),
        )
        .unwrap()
    };
    let l3 = line(jf.head());
    let rec = IntentRecord {
        op: "keys.rotate".into(),
        args_redacted: json!({"realm": "shop"}),
        target_config: Some(json!({"revision": 2})),
        head_before: jf.head(),
        lines: vec![l3.clone(), line(l3.head())],
        staging_ids: vec![4, 9],
        step: "lines_built".into(),
        kids: vec!["k".repeat(43)],
        rows: None,
    };
    write_intent(&env.witness, &env.rid, &rec).unwrap();
    assert_eq!(
        read_intent(&env.witness, &env.rid).unwrap(),
        Some(rec.clone())
    );

    let broken = IntentRecord {
        lines: vec![l3.clone(), l3],
        ..rec
    };
    write_intent(&env.witness, &env.rid, &broken).unwrap();
    assert!(matches!(
        read_intent(&env.witness, &env.rid),
        Err(nbm_journal::JournalError::BadRecord { .. })
    ));
    nbm_journal::remove_intent(&env.witness, &env.rid).unwrap();
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
    assert!(nbm_journal::remove_intent(&env.witness, &env.rid).is_err());
}

fn forge_store_head(store: &mut nbm_store::Store, seq: u64) {
    store
        .write_tx(|tx| meta::set_journal_head(tx, Head { seq, hash: [9; 32] }))
        .unwrap();
}

fn applied_line() -> (Event, serde_json::Value, serde_json::Value) {
    (
        Event::RealmApplied,
        json!({"revision": 2, "config": {"roles": []}}),
        json!({}),
    )
}

fn finalise_op<'a>(
    none: &'a dyn Fn(&rusqlite::Transaction) -> Result<(), nbm_store::StoreError>,
    finalise: bool,
) -> OpCommit<'a> {
    OpCommit {
        name: "restore.finalise",
        store_effects: none,
        admin_lines: vec![applied_line()],
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise,
        lines_from_effects: None,
    }
}

#[test]
fn rollback_detected_store_behind_witness_refused_unless_finalise() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let journal_before = std::fs::read(&env.journal).unwrap();
    let witness_before = read_head(&env.witness, &env.rid).unwrap();
    // An older store put back: its head is behind the witness head (seq 2).
    forge_store_head(&mut store, 1);
    stage(&mut store, &role_assigned());
    let clock = FixedClock(NOW);
    let err = commit(&mut ctx(&env, &mut jf, &clock), &mut store, None).unwrap_err();
    assert_eq!(err.code, nbm_types::ErrorCode::RealmNotReady);
    assert!(err.message.contains("older than its journal"), "{err}");
    assert_eq!(std::fs::read(&env.journal).unwrap(), journal_before);
    assert_eq!(read_head(&env.witness, &env.rid).unwrap(), witness_before);
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
    assert_eq!(outbox_len(&mut store), 1);
    assert_eq!(store_head(&mut store).seq, 1);

    // The same holds for an admin op ...
    let none = |_: &rusqlite::Transaction| Ok(());
    let refused = commit(
        &mut ctx(&env, &mut jf, &clock),
        &mut store,
        Some(finalise_op(&none, false)),
    );
    assert!(refused.is_err());
    assert_eq!(std::fs::read(&env.journal).unwrap(), journal_before);
    // ... unless it is finalise's commit: only its own line, numbered from the file.
    let op = finalise_op(&none, true);
    let head = commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap();
    assert_eq!(head.seq, 3, "numbered from the file, not the store");
    assert_eq!(store_head(&mut store), head);
    assert_eq!(read_lines(&env.journal)[2]["event"], "realm.applied");
    assert_eq!(outbox_len(&mut store), 1, "the staged row is not read");
    let intent = read_intent(&env.witness, &env.rid).unwrap().unwrap();
    assert_eq!(intent.step, "witness_written");
}

#[test]
fn finalise_commit_keeps_intent_at_witness_written() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let clock = FixedClock(NOW);
    let none = |_: &rusqlite::Transaction| Ok(());
    let op = finalise_op(&none, true);
    let head = commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap();
    assert_eq!(head.seq, 3);
    let intent = read_intent(&env.witness, &env.rid).unwrap().unwrap();
    assert_eq!(intent.op, "restore.finalise");
    assert_eq!(intent.step, "witness_written");
    let written: Vec<serde_json::Value> = intent.lines.iter().map(|l| l.to_value()).collect();
    assert_eq!(written, read_lines(&env.journal)[2..].to_vec());
    assert_eq!(read_head(&env.witness, &env.rid).unwrap(), Some(head));
}

#[test]
fn finalise_commit_takes_no_staged_rows() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    stage(&mut store, &role_assigned());
    stage(&mut store, &role_assigned());
    let clock = FixedClock(NOW);
    let none = |_: &rusqlite::Transaction| Ok(());
    let op = finalise_op(&none, true);
    commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap();
    let lines = read_lines(&env.journal);
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[2]["origin"], "admin");
    assert_eq!(lines[2]["event"], "realm.applied");
    let intent = read_intent(&env.witness, &env.rid).unwrap().unwrap();
    assert!(intent.staging_ids.is_empty());
    assert_eq!(outbox_len(&mut store), 2);
}

#[test]
fn missing_witness_head_refused_unless_store_is_genesis() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    std::fs::remove_file(nbm_journal::witness_head_path(&env.witness, &env.rid)).unwrap();
    stage(&mut store, &role_assigned());
    let clock = FixedClock(NOW);
    let err = commit(&mut ctx(&env, &mut jf, &clock), &mut store, None).unwrap_err();
    assert_eq!(err.code, nbm_types::ErrorCode::RealmNotReady);
    assert_eq!(jf.head().seq, 2);
    // Even a genesis store (seq 0) can't proceed once the journal has lines but no witness
    // head: the journal can't be shown to extend anything. (Realm creation commits onto an
    // empty journal, which is allowed.)
    forge_store_head(&mut store, 0);
    let err = commit(&mut ctx(&env, &mut jf, &clock), &mut store, None).unwrap_err();
    assert_eq!(err.code, nbm_types::ErrorCode::RealmNotReady);
    assert_eq!(jf.head().seq, 2);
}

#[test]
fn store_ahead_of_witness_proceeds() {
    // A crash between steps 7 and 8 leaves the store head ahead of the witness head.
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    forge_store_head(&mut store, 5);
    stage(&mut store, &role_assigned());
    assert_eq!(flush(&env, &mut jf, &mut store, NOW).seq, 3);
}

#[test]
fn oversize_row_refused_as_too_large_without_parsing() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    // Valid JSON, far over 4 KiB but under the store's 1 MiB length limit.
    let mut big = role_assigned();
    big["claimed_actor"]["pad"] = json!("x".repeat(200_000));
    stage(&mut store, &big);
    stage(&mut store, &role_assigned());
    flush(&env, &mut jf, &mut store, NOW);
    let lines = read_lines(&env.journal);
    assert_eq!(lines[2]["event"], "role.assigned");
    assert_eq!(
        lines[3]["subject"],
        json!({"count": 1, "reasons": {"too_large": 1}})
    );
    assert_eq!(outbox_len(&mut store), 0);
}

#[test]
fn lines_from_effects_are_built_in_the_transaction_after_admin_lines() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    let clock = FixedClock(NOW);
    let none = |_: &rusqlite::Transaction| Ok(());
    let hook = |_: &rusqlite::Transaction| {
        Ok(vec![(
            Event::RolePurged,
            json!({"role": "editor"}),
            json!({}),
        )])
    };
    let op = OpCommit {
        name: "realm.prune",
        store_effects: &none,
        admin_lines: vec![(
            Event::JournalRefused,
            json!({"count": 1, "reasons": {"bad_json": 1}}),
            json!({}),
        )],
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: Some(&hook),
    };
    let head = commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap();
    assert_eq!(head.seq, 4);
    let text = std::fs::read_to_string(&env.journal).unwrap();
    let events: Vec<_> = text.lines().rev().take(2).collect();
    assert!(events[0].contains("role.purged") && events[1].contains("journal.refused"));
}

#[test]
fn refused_in_store_effects_returns_it_and_writes_nothing() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    stage(&mut store, &role_assigned());
    let lines_before = read_lines(&env.journal).len();
    let conflict = nbm_types::NbmError::new(
        nbm_types::ErrorCode::Conflict,
        Some("/args/user_id".into()),
        "The user is the realm's last admin.",
        "Promote another admin first.",
    );
    let clock = FixedClock(NOW);
    let refuse = |tx: &rusqlite::Transaction| {
        // A change made before the refusal must roll back with it.
        tx.execute("UPDATE config_copy SET revision = 77", [])
            .map_err(|e| nbm_store::StoreError::Migration(e.to_string()))?;
        Err(nbm_store::StoreError::Refused(conflict.clone()))
    };
    let op = OpCommit {
        name: "member.disable",
        store_effects: &refuse,
        admin_lines: vec![],
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    let err = commit(&mut ctx(&env, &mut jf, &clock), &mut store, Some(op)).unwrap_err();
    assert_eq!(err, conflict);
    assert!(read_intent(&env.witness, &env.rid).unwrap().is_none());
    assert_eq!(read_lines(&env.journal).len(), lines_before);
    assert_eq!(jf.head().seq, 2);
    assert_eq!(
        outbox_len(&mut store),
        1,
        "the outbox row stays for the next commit"
    );
    let rev: i64 = store
        .write_tx(|tx| {
            tx.query_row("SELECT revision FROM config_copy", [], |r| r.get(0))
                .map_err(|e| nbm_store::StoreError::Migration(e.to_string()))
        })
        .unwrap();
    assert_ne!(rev, 77, "the transaction rolled back");
}

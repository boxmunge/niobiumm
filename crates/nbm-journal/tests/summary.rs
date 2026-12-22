#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_journal::{JournalError, JournalFile};
use std::io::Write;

#[test]
fn summary_reports_head_last_time_and_no_tear() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let head = jf.head();
    drop(jf);
    let s = JournalFile::summarise(&env.journal).unwrap();
    assert_eq!(s.head, head);
    assert_eq!(s.last_at, Some(NOW));
    assert!(!s.torn);
}

#[test]
fn summary_tolerates_a_torn_tail_and_does_not_lock() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    // The live writer keeps its lock; summarising must not need it.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&env.journal)
        .unwrap();
    f.write_all(b"{\"jv\":1,\"seq\":3").unwrap();
    let s = JournalFile::summarise(&env.journal).unwrap();
    assert_eq!(s.head, jf.head());
    assert!(s.torn);
}

#[test]
fn summary_of_a_missing_file_is_an_io_error() {
    let env = Env::new();
    assert!(matches!(
        JournalFile::summarise(&env.journal),
        Err(JournalError::Io { .. })
    ));
}

#[test]
fn summary_records_the_latest_refusal_time() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    assert_eq!(
        JournalFile::summarise(&env.journal)
            .unwrap()
            .last_refused_at,
        None
    );
    for at in [NOW + 10, NOW + 20] {
        stage_raw(&mut store, b"{not json");
        flush(&env, &mut jf, &mut store, at);
    }
    stage(&mut store, &role_assigned());
    flush(&env, &mut jf, &mut store, NOW + 30);
    let s = JournalFile::summarise(&env.journal).unwrap();
    assert_eq!(s.last_refused_at, Some(NOW + 20));
    assert_eq!(s.last_at, Some(NOW + 30));
}

#[test]
fn gen_file_is_exactly_64_lowercase_hex() {
    use nbm_journal::witness::{read_gen, witness_gen_path, write_gen};
    let env = Env::new();
    assert_eq!(read_gen(&env.witness, &env.rid).unwrap(), None);
    write_gen(&env.witness, &env.rid, [0xab; 32]).unwrap();
    let path = witness_gen_path(&env.witness, &env.rid);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "ab".repeat(32));
    assert_eq!(read_gen(&env.witness, &env.rid).unwrap(), Some([0xab; 32]));
    for bad in [
        format!("{}\n", "ab".repeat(32)),
        "AB".repeat(32),
        "ab".repeat(31),
    ] {
        std::fs::write(&path, bad).unwrap();
        assert!(matches!(
            read_gen(&env.witness, &env.rid),
            Err(JournalError::BadRecord { .. })
        ));
    }
}

#[test]
fn last_applied_config_is_the_latest_realm_applied() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    drop(jf);
    let got = JournalFile::last_applied_config(&env.journal).unwrap();
    let lines = std::fs::read_to_string(&env.journal).unwrap();
    let want = lines
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .rfind(|l| l["event"] == "realm.applied")
        .map(|l| l["subject"]["config"].clone());
    assert_eq!(got, want);
    assert_eq!(got, Some(serde_json::json!({"roles": []})));
    assert!(matches!(
        JournalFile::last_applied_config(&env.root.join("absent.jsonl")),
        Err(JournalError::Io { .. })
    ));
}

#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_journal::{export_journal, Actor, InstanceJournal, JournalError, JournalFile, ZERO_HASH};
use nbm_types::{Host, RealmSlug};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;

fn dest(env: &Env) -> PathBuf {
    env.root.join("export.jsonl")
}

fn append_raw(path: &std::path::Path, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(bytes).unwrap();
}

/// A realm journal with three lines, closed.
fn three_lines(env: &Env) -> nbm_store::Head {
    let (mut jf, mut store) = env.create_realm();
    run_op(
        env,
        &mut jf,
        &mut store,
        "t",
        vec![(
            nbm_journal::Event::RealmApplied,
            serde_json::json!({"revision": 2, "config": {"roles": []}}),
            serde_json::json!({}),
        )],
    );
    jf.head()
}

#[test]
fn export_copies_bytes_and_reports_head() {
    let env = Env::new();
    let head = three_lines(&env);
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    let src = std::fs::read(&env.journal).unwrap();
    let copy = std::fs::read(dest(&env)).unwrap();
    assert_eq!(src, copy);
    assert_eq!(out.head, head);
    assert_eq!(out.head, JournalFile::open(&env.journal).unwrap().head());
    assert_eq!(out.head.seq, 3);
    assert_eq!(out.bytes, u64::try_from(copy.len()).unwrap());
    assert_eq!(out.sha256, <[u8; 32]>::from(Sha256::digest(&copy)));
}

#[test]
fn export_excludes_torn_tail() {
    let env = Env::new();
    let head = three_lines(&env);
    let before = std::fs::read(&env.journal).unwrap();
    append_raw(&env.journal, b"{\"jv\":1,\"seq\"");
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    assert_eq!(std::fs::read(dest(&env)).unwrap(), before);
    assert_eq!(out.head, head);
}

#[test]
fn export_of_empty_journal() {
    let env = Env::new();
    std::fs::write(&env.journal, b"").unwrap();
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    assert_eq!(out.bytes, 0);
    assert_eq!(out.head.seq, 0);
    assert_eq!(out.head.hash, ZERO_HASH);
    assert_eq!(out.sha256, <[u8; 32]>::from(Sha256::digest(b"")));
}

#[test]
fn export_copies_newer_jv_raw() {
    let env = Env::new();
    let hash = "ab".repeat(32);
    let line = format!("{{\"jv\":99,\"seq\":7,\"hash\":\"{hash}\"}}\n");
    std::fs::write(&env.journal, &line).unwrap();
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    assert_eq!(std::fs::read(dest(&env)).unwrap(), line.as_bytes());
    assert_eq!(out.head.seq, 7);
    assert_eq!(out.head.hash, [0xab; 32]);
}

#[test]
fn export_copies_broken_chain_raw() {
    let env = Env::new();
    three_lines(&env);
    let text = std::fs::read_to_string(&env.journal).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let last: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
    lines[1] = lines[1].replace("\"revision\":1", "\"revision\":9");
    assert_ne!(lines[1], text.lines().nth(1).unwrap());
    let edited = format!("{}\n", lines.join("\n"));
    std::fs::write(&env.journal, &edited).unwrap();
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    assert_eq!(std::fs::read(dest(&env)).unwrap(), edited.as_bytes());
    assert_eq!(out.head.seq, last["seq"].as_u64().unwrap());
    assert_eq!(
        out.head.hash,
        nbm_store::witness::parse_hex32(last["hash"].as_str().unwrap()).unwrap()
    );
}

#[test]
fn export_refuses_last_line_without_head() {
    let env = Env::new();
    std::fs::write(&env.journal, b"{}\n").unwrap();
    let err = export_journal(&env.journal, &dest(&env)).unwrap_err();
    assert!(matches!(err, JournalError::Corrupt { .. }), "{err:?}");
    assert!(!dest(&env).exists());
}

#[test]
fn export_while_locked_is_locked() {
    let env = Env::new();
    let (_jf, _store) = env.create_realm();
    let held = JournalFile::open(&env.journal);
    // create_realm's handle still holds the lock, so the open above is Locked too.
    assert!(matches!(held, Err(JournalError::Locked { .. })));
    let err = export_journal(&env.journal, &dest(&env)).unwrap_err();
    assert!(matches!(err, JournalError::Locked { .. }), "{err:?}");
    assert!(!dest(&env).exists());
}

#[test]
fn instance_export_under_held_lock() {
    let env = Env::new();
    let path = env.root.join("instance.jsonl");
    let mut ij = InstanceJournal::create(&path).unwrap();
    ij.append_created(
        NOW,
        &Actor::Socket("operator:test"),
        &rid(),
        &RealmSlug::parse("shop").unwrap(),
        &Host::parse("auth.example.com").unwrap(),
    )
    .unwrap();
    let out = ij.export_to(&dest(&env)).unwrap();
    assert_eq!(out.head, ij.head());
    assert_eq!(
        std::fs::read(dest(&env)).unwrap(),
        std::fs::read(&path).unwrap()
    );
    assert!(matches!(
        export_journal(&path, &env.root.join("e2.jsonl")),
        Err(JournalError::Locked { .. })
    ));
}

fn canonical_head_line(seq: u64, pad: usize) -> String {
    let hash = "cd".repeat(32);
    format!(
        "{{\"jv\":1,\"seq\":{seq},\"hash\":\"{hash}\",\"pad\":\"{}\"}}\n",
        "x".repeat(pad)
    )
}

#[test]
fn export_line_straddling_a_read_boundary() {
    let env = Env::new();
    let mut text = String::new();
    for seq in 1..=3 {
        // 40 KiB lines: the second straddles the 64 KiB chunk edge.
        text.push_str(&canonical_head_line(seq, 40 * 1024));
    }
    std::fs::write(&env.journal, &text).unwrap();
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    assert_eq!(std::fs::read(dest(&env)).unwrap(), text.as_bytes());
    assert_eq!(out.head.seq, 3);
}

#[test]
fn export_last_line_longer_than_a_chunk() {
    let env = Env::new();
    let mut text = canonical_head_line(1, 10);
    text.push_str(&canonical_head_line(2, 200 * 1024));
    std::fs::write(&env.journal, &text).unwrap();
    append_raw(&env.journal, &vec![b'y'; 150 * 1024]);
    let out = export_journal(&env.journal, &dest(&env)).unwrap();
    assert_eq!(std::fs::read(dest(&env)).unwrap(), text.as_bytes());
    assert_eq!(out.head.seq, 2);
    assert_eq!(out.bytes, u64::try_from(text.len()).unwrap());
}

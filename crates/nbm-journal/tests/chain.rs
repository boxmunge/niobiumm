#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;

use common::*;
use nbm_journal::{
    chain_hash, read_head, witness_head_path, Event, InstanceJournal, JournalError, JournalFile,
    JournalLine, Origin,
};
use nbm_types::{Host, RealmId, RealmSlug};
use serde_json::json;
use std::fs;
use std::io::Write;

#[test]
fn chain_hash_is_sha256_of_prev_and_canonical_line() {
    use sha2::{Digest, Sha256};
    let v = json!({"b": 1, "a": "x"});
    let mut h = Sha256::new();
    h.update([0u8; 32]);
    h.update(br#"{"a":"x","b":1}"#);
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(chain_hash(&[0; 32], &v), want);
}

/// The field-by-field canonical writer equals the hash rule over the generic JSON form.
#[test]
fn line_bytes_and_hash_match_the_generic_canonical_form() {
    use nbm_store::Head;
    let id = RealmId::parse("rlm_5y8ze13semhavg0a4t4ajgpbyc").unwrap();
    let prev = Head {
        seq: 41,
        hash: [0xab; 32],
    };
    let odd = json!({"z": [1, -2, 1.5, null, "a\"b\\c\n\u{1}é"], "é": {"b": true, "a": {}}});
    for (at, subject, actor, details) in [
        (
            -5,
            json!({"user_id": "01jf0000000000000000000001"}),
            json!({"kind": "system"}),
            json!({}),
        ),
        (
            i64::MAX,
            odd.clone(),
            json!({"kind": "admin_socket", "id": "x\u{7f}"}),
            odd,
        ),
    ] {
        let l = JournalLine::seal(
            prev,
            at,
            Origin::Front,
            &id,
            Event::UserDisabled,
            subject,
            actor,
            details,
        )
        .unwrap();
        let mut v = l.to_value();
        let mut want = nbm_types::canonical_json(&v);
        want.push(b'\n');
        assert_eq!(l.to_line_bytes(), want);
        v.as_object_mut().unwrap().remove("hash");
        assert_eq!(l.compute_hash(), chain_hash(&[0xab; 32], &v));
        assert_eq!(l.head().hash, chain_hash(&[0xab; 32], &v));
    }
}

#[test]
fn first_commit_writes_seq_1_with_zero_prev() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let lines = read_lines(&env.journal);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["seq"], 1);
    assert_eq!(lines[0]["prev"], "0".repeat(64));
    assert_eq!(lines[0]["event"], "realm.created");
    assert_eq!(lines[1]["prev"], lines[0]["hash"]);
    assert_eq!(jf.head().seq, 2);
    assert_eq!(JournalFile::verify_chain(&env.journal).unwrap(), jf.head());
}

#[test]
fn chain_detects_rewrite() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let good = fs::read_to_string(&env.journal).unwrap();
    assert!(JournalFile::verify_chain(&env.journal).is_ok());
    drop(jf);

    // Content changed, hash left alone.
    fs::write(
        &env.journal,
        good.replace("\"revision\":1", "\"revision\":7"),
    )
    .unwrap();
    assert!(matches!(
        JournalFile::verify_chain(&env.journal),
        Err(JournalError::Corrupt { line: 2, .. })
    ));

    // Same content, non-canonical serialisation.
    fs::write(&env.journal, good.replacen("{\"actor\"", "{ \"actor\"", 1)).unwrap();
    assert!(matches!(
        JournalFile::verify_chain(&env.journal),
        Err(JournalError::Corrupt { line: 1, .. })
    ));

    // A line removed from the middle breaks seq contiguity.
    let first = good.lines().next().unwrap();
    fs::write(&env.journal, format!("{first}\n{first}\n")).unwrap();
    assert!(matches!(
        JournalFile::verify_chain(&env.journal),
        Err(JournalError::Corrupt { line: 2, .. })
    ));
}

#[test]
fn chain_detects_truncation_against_witness() {
    let env = Env::new();
    let (mut jf, mut store) = env.create_realm();
    stage(&mut store, &role_assigned());
    let head = flush(&env, &mut jf, &mut store, NOW);
    assert_eq!(head.seq, 3);
    let witness = read_head(&env.witness, &env.rid).unwrap().unwrap();
    assert_eq!(witness, head);
    assert!(witness_head_path(&env.witness, &env.rid).exists());
    drop(jf);

    let text = fs::read_to_string(&env.journal).unwrap();
    let two: String = text.lines().take(2).map(|l| format!("{l}\n")).collect();
    fs::write(&env.journal, two).unwrap();
    // The chain alone still verifies ...
    assert_eq!(JournalFile::verify_chain(&env.journal).unwrap().seq, 2);
    // ... but it no longer extends the witness head.
    assert!(matches!(
        JournalFile::verify_against_witness(&env.journal, witness),
        Err(JournalError::BehindWitness {
            file_seq: 2,
            witness_seq: 3,
            ..
        })
    ));
}

#[test]
fn witness_hash_mismatch_detected() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let mut forged = jf.head();
    forged.hash[0] ^= 1;
    assert!(matches!(
        JournalFile::verify_against_witness(&env.journal, forged),
        Err(JournalError::WitnessMismatch { seq: 2, .. })
    ));
    assert_eq!(
        JournalFile::verify_against_witness(&env.journal, jf.head()).unwrap(),
        jf.head()
    );
}

#[test]
fn torn_tail_and_newer_jv_reported_distinctly() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    drop(jf);
    let good = fs::read(&env.journal).unwrap();

    let mut torn = good.clone();
    torn.extend_from_slice(b"{\"actor\":{\"kind\"");
    fs::write(&env.journal, &torn).unwrap();
    assert!(matches!(
        JournalFile::verify_chain(&env.journal),
        Err(JournalError::Torn { offset, .. }) if offset == u64::try_from(good.len()).unwrap()
    ));

    let mut newer = good.clone();
    newer.extend_from_slice(b"{\"jv\":2,\"seq\":3}\n");
    fs::write(&env.journal, &newer).unwrap();
    assert!(matches!(
        JournalFile::verify_chain(&env.journal),
        Err(JournalError::TooNew { jv: 2, line: 3, .. })
    ));
}

#[test]
fn journal_is_flocked_exclusively() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    assert!(matches!(
        JournalFile::open(&env.journal),
        Err(JournalError::Locked { .. })
    ));
    drop(jf);
    assert!(JournalFile::open(&env.journal).is_ok());
}

#[test]
fn append_refuses_a_line_that_does_not_extend_the_head() {
    let env = Env::new();
    let (mut jf, _store) = env.create_realm();
    let mut stale = jf.head();
    stale.seq = 1;
    let line = JournalLine::seal(
        stale,
        NOW,
        Origin::Admin,
        &env.rid,
        Event::KeysRotated,
        json!({"active_kid": "a".repeat(43)}),
        json!({"kind": "system"}),
        json!({}),
    )
    .unwrap();
    assert!(jf.append(&[line]).is_err());
    assert_eq!(JournalFile::verify_chain(&env.journal).unwrap().seq, 2);
}

#[test]
fn reconcile_tail_truncates_torn_line_and_appends_missing() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let h2 = jf.head();
    let seal = |prev, kid: char| {
        JournalLine::seal(
            prev,
            NOW,
            Origin::Admin,
            &env.rid,
            Event::KeysRotated,
            json!({"active_kid": kid.to_string().repeat(43)}),
            json!({"kind": "system"}),
            json!({}),
        )
        .unwrap()
    };
    let l3 = seal(h2, 'a');
    let l4 = seal(l3.head(), 'b');
    let l5 = seal(l4.head(), 'c');
    drop(jf);

    // The crash left line 3 whole and line 4 torn.
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(&env.journal)
        .unwrap();
    f.write_all(&l3.to_line_bytes()).unwrap();
    let b4 = l4.to_line_bytes();
    f.write_all(&b4[..b4.len() / 2]).unwrap();
    drop(f);

    let mut jf = JournalFile::open(&env.journal).unwrap();
    assert!(jf.torn_tail().is_some());
    assert_eq!(jf.head().seq, 3);
    let expected = [l3.clone(), l4.clone(), l5.clone()];
    jf.reconcile_tail(&expected).unwrap();
    assert_eq!(jf.head(), l5.head());
    assert!(jf.torn_tail().is_none());
    // Running it again never doubles a line.
    jf.reconcile_tail(&expected).unwrap();
    drop(jf);
    assert_eq!(JournalFile::verify_chain(&env.journal).unwrap(), l5.head());
    assert_eq!(read_lines(&env.journal).len(), 5);

    // A recorded line that differs from the file's line at that seq is divergence.
    let other3 = seal(h2, 'z');
    let mut jf = JournalFile::open(&env.journal).unwrap();
    assert!(jf.reconcile_tail(&[other3]).is_err());
}

#[test]
fn instance_realm_set_is_created_minus_tombstoned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("instance.jsonl");
    let a = RealmId::parse("rlm_01jf00000000000000000000aa").unwrap();
    let b = RealmId::parse("rlm_01jf00000000000000000000bb").unwrap();
    let host = Host::parse("auth.example.com").unwrap();
    let actor = nbm_journal::Actor::Socket("operator:test");
    {
        let mut ij = InstanceJournal::create(&path).unwrap();
        let shop = RealmSlug::parse("shop").unwrap();
        ij.append_created(NOW, &actor, &a, &shop, &host).unwrap();
        ij.append_created(NOW, &actor, &b, &RealmSlug::parse("blog").unwrap(), &host)
            .unwrap();
        ij.append_tombstoned(NOW, &actor, &a).unwrap();
        // A tombstoned slug is never reused, and a realm id never twice.
        assert!(ij.append_created(NOW, &actor, &b, &shop, &host).is_err());
        let c = RealmId::parse("rlm_01jf00000000000000000000cc").unwrap();
        assert!(ij.append_created(NOW, &actor, &c, &shop, &host).is_err());
        assert!(ij.append_tombstoned(NOW, &actor, &a).is_err());
    }
    let ij = InstanceJournal::open(&path).unwrap();
    let realms = ij.realms();
    assert_eq!(realms.keys().collect::<Vec<_>>(), vec![&b]);
    assert_eq!(realms[&b].slug.as_str(), "blog");
    assert_eq!(realms[&b].auth_host.as_str(), "auth.example.com");
    assert!(ij.is_tombstoned("shop"));
    assert!(ij.is_tombstoned(&a.to_string()));
    assert!(!ij.is_tombstoned("blog"));
    assert!(!ij.is_tombstoned(&b.to_string()));
    let lines = read_lines(&path);
    assert_eq!(lines[2]["event"], "realm.tombstoned");
    assert_eq!(
        lines[2]["subject"],
        json!({"realm_id": a.to_string(), "slug": "shop"})
    );
    assert_eq!(lines[2]["origin"], "admin");
}

#[test]
fn hash_valid_line_that_no_commit_could_write_is_corrupt() {
    let env = Env::new();
    let (jf, _store) = env.create_realm();
    let head = jf.head();
    drop(jf);
    let good = fs::read(&env.journal).unwrap();
    for (origin, event, subject) in [
        (
            Origin::Front,
            Event::RealmApplied,
            json!({"revision": 9, "config": {}}),
        ),
        (
            Origin::Admin,
            Event::RoleAssigned,
            json!({"user_id": UID, "role": "x", "extra": 1}),
        ),
        (
            Origin::Admin,
            Event::RealmTombstoned,
            json!({"realm_id": RID, "slug": "shop"}),
        ),
    ] {
        let line = JournalLine::seal(
            head,
            NOW,
            origin,
            &env.rid,
            event,
            subject,
            json!({"kind": "front"}),
            json!({}),
        )
        .unwrap();
        let mut bytes = good.clone();
        bytes.extend_from_slice(&line.to_line_bytes());
        fs::write(&env.journal, &bytes).unwrap();
        assert!(
            matches!(
                JournalFile::verify_chain(&env.journal),
                Err(JournalError::Corrupt { line: 3, .. })
            ),
            "{}",
            event.as_str()
        );
    }
}

#[test]
fn reconcile_tail_on_a_newer_journal_version_is_unsupported_not_divergence() {
    let env = Env::new();
    let (mut jf, _store) = env.create_realm();
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(&env.journal)
        .unwrap();
    f.write_all(b"{\"jv\":99}\n").unwrap();
    drop(f);
    let e = jf.reconcile_tail(&[]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::Unsupported, "{e}");
}

//! Classification on a temp root: complete, a start in a superseded file, a raw
//! copy, a missing journal; and the gap refusals.
use super::*;
use crate::timefmt::rfc3339;
use nbm_journal::{
    commit, history::superseded_name, reanchor, write_head, Actor, Anchor, CommitCtx, IntentExtra,
    JournalFile, OpCommit, Origin,
};
use nbm_store::{create_store, meta::set_snapshot_identity, open_store, OpenMode};
use nbm_types::Clock;
use serde_json::json;

const NOW: i64 = 1_766_140_800;
const SNAP_GEN: [u8; 32] = [7; 32];

struct Fixed;
impl Clock for Fixed {
    fn now(&self) -> i64 {
        NOW
    }
}

struct Root {
    _dir: tempfile::TempDir,
    paths: Paths,
    id: RealmId,
    /// The attested head, and the journal head after `snapshot.taken`.
    attested: Head,
    head: Head,
}

/// A realm with `realm.created`, `realm.applied` and a `snapshot.taken` of the store at
/// line 2; the store carries the snapshot's identity (`attest`) or none (a raw copy).
fn root(attest: bool) -> Root {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path().canonicalize().unwrap());
    for d in [paths.stores_dir(), paths.journal_dir(), paths.witness_dir()] {
        std::fs::create_dir_all(d).unwrap();
    }
    let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
    create_store(&paths.store(&id), &id, [1; 32]).unwrap();
    let mut store = open_store(&paths.store(&id), &id, OpenMode::Admin).unwrap();
    let mut jf = JournalFile::create(&paths.realm_journal(&id)).unwrap();
    let mut c = CommitCtx {
        journal: &mut jf,
        realm_id: &id,
        witness_dir: &paths.witness_dir(),
        clock: &Fixed,
        actor: Actor::System,
    };
    let mut lines = |lines: Vec<(Event, Value)>| {
        let op = OpCommit {
            name: "test",
            store_effects: &|_| Ok(()),
            admin_lines: lines.into_iter().map(|(e, s)| (e, s, json!({}))).collect(),
            intent_extra: IntentExtra::default(),
            after_intent: None,
            finalise: false,
            lines_from_effects: None,
        };
        commit(&mut c, &mut store, Some(op)).unwrap()
    };
    let attested = lines(vec![
        (
            Event::RealmCreated,
            json!({"slug": "shop", "auth_host": "auth.example.com"}),
        ),
        (
            Event::RealmApplied,
            json!({"revision": 1, "config": {"roles": []}}),
        ),
    ]);
    let taken = json!({
        "generation_sha256": hex32(&Sha256::digest(SNAP_GEN).into()),
        "head": head_to_value(attested),
    });
    let head = lines(vec![(Event::SnapshotTaken, taken)]);
    let identity = if attest {
        (SNAP_GEN, Some(attested))
    } else {
        ([1; 32], None)
    };
    store
        .write_tx(|tx| set_snapshot_identity(tx, identity.0, identity.1))
        .unwrap();
    // As a put-back snapshot: the main file alone holds it.
    store.checkpoint_truncate().unwrap();
    Root {
        _dir: dir,
        paths,
        id,
        attested,
        head,
    }
}

fn args(accept: bool) -> Args {
    serde_json::from_value(json!({"realm": "shop", "accept_journal_gap": accept})).unwrap()
}

fn run(r: &Root, accept: bool) -> Result<Coverage, NbmError> {
    check(&r.paths, &r.id, "shop", &args(accept))
}

/// The gap refusal's message and fix.
fn refusal(r: &Root) -> (String, String) {
    let e = run(r, false).unwrap_err();
    assert_eq!(
        (e.code, e.field.as_deref()),
        (ErrorCode::Conflict, Some("/args/accept_journal_gap"))
    );
    (e.message, e.fix)
}

fn fix(time: &str) -> String {
    format!("Put back the newest off-box copy of the journal, or confirm that revocations after {time} can't be re-applied and run finalise with accept_journal_gap.")
}

#[test]
fn verified_head_in_current_file_is_complete() {
    let r = root(true);
    let got = run(&r, false).unwrap();
    let want = Coverage {
        mode: Mode::Complete,
        start: Some(r.attested),
        old: Some(r.head),
        prior_epoch: None,
        generation: SNAP_GEN,
        unflushed: false,
        members: got.members,
    };
    assert_eq!(got, want);
    assert_eq!(Mode::Complete.as_str(), "complete");
}

#[test]
fn verified_head_in_superseded_file_is_gap_with_start() {
    let r = root(true);
    let a = Anchor::plan(&r.id, Some(r.head), "20251220T000000Z", NOW, json!({})).unwrap();
    let anchored = reanchor(&r.paths.journal_dir(), &r.id, &a).unwrap();
    write_head(&r.paths.witness_dir(), &r.id, anchored).unwrap();
    let got = run(&r, true).unwrap();
    let want = Coverage {
        mode: Mode::Gap,
        start: Some(r.attested),
        old: Some(anchored),
        prior_epoch: None,
        generation: SNAP_GEN,
        unflushed: false,
        members: got.members,
    };
    assert_eq!(got, want);
    let t = rfc3339(NOW).unwrap();
    let msg = format!("This backup of shop was taken before its revocation journal was re-anchored, so revocations between {t} and the re-anchor are unknown.");
    assert_eq!(refusal(&r), (msg, fix(&t)));
}

#[test]
fn raw_copy_is_gap_without_start() {
    let r = root(false);
    let got = run(&r, true).unwrap();
    let want = Coverage {
        mode: Mode::Gap,
        start: None,
        old: Some(r.head),
        prior_epoch: None,
        generation: [1; 32],
        unflushed: false,
        members: got.members,
    };
    assert_eq!(got, want);
    let msg = "The restored store of shop has no attested journal head (a raw copy, not an export.snapshot).";
    assert_eq!(refusal(&r), (msg.into(), fix("this backup was taken")));
    assert_eq!(Mode::Gap.as_str(), "gap");
}

#[test]
fn no_current_file_is_missing() {
    let r = root(true);
    std::fs::remove_file(r.paths.realm_journal(&r.id)).unwrap();
    std::fs::remove_file(nbm_journal::witness_head_path(
        &r.paths.witness_dir(),
        &r.id,
    ))
    .unwrap();
    let got = run(&r, true).unwrap();
    let want = Coverage {
        mode: Mode::Missing,
        start: None,
        old: None,
        prior_epoch: None,
        generation: SNAP_GEN,
        unflushed: false,
        members: got.members,
    };
    assert_eq!(got, want);
    let msg = "Realm shop has no revocation journal, so revocations made after this backup can't be re-applied.";
    assert_eq!(refusal(&r), (msg.into(), fix("this backup was taken")));
    assert_eq!(Mode::Missing.as_str(), "missing");
}

/// Replaces the first `from` in line `n` (1-based) of `path`.
fn edit_line(path: &std::path::Path, n: usize, from: &str, to: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let line = &mut lines[n.checked_sub(1).unwrap()];
    assert!(line.contains(from), "{line}");
    *line = line.replacen(from, to, 1);
    std::fs::write(
        path,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .unwrap();
}

/// The entry number N: `first_seq + line - 1` in a superseded file, `line` for a bad first line,
/// and the linking line's seq for a broken link.
#[test]
fn damage_entry_in_superseded_file() {
    let r = root(true);
    let dir = r.paths.journal_dir();
    let oldest = dir.join(superseded_name(&r.id, "20251220T000000Z"));
    let a = Anchor::plan(&r.id, Some(r.head), "20251220T000000Z", NOW, json!({})).unwrap();
    let started = reanchor(&dir, &r.id, &a).unwrap();
    let subject = json!({"revision": 2, "config": {"roles": []}});
    let next = JournalLine::seal(
        started,
        NOW,
        Origin::Admin,
        &r.id,
        Event::RealmApplied,
        subject,
        json!({}),
        json!({}),
    )
    .unwrap();
    let cur = r.paths.realm_journal(&r.id);
    let mut bytes = std::fs::read(&cur).unwrap();
    bytes.extend(next.to_line_bytes());
    std::fs::write(&cur, bytes).unwrap();
    let b = Anchor::plan(&r.id, Some(next.head()), "20251221T000000Z", NOW, json!({})).unwrap();
    write_head(
        &r.paths.witness_dir(),
        &r.id,
        reanchor(&dir, &r.id, &b).unwrap(),
    )
    .unwrap();
    let mid = dir.join(superseded_name(&r.id, "20251221T000000Z"));
    let entry = |r: &Root| {
        let e = run(r, true).unwrap_err();
        assert_eq!(
            (e.code, e.field.as_deref()),
            (ErrorCode::Conflict, Some("/args/realm"))
        );
        e.message
    };
    let damaged =
        |n: u64| format!("The revocation journal for shop is damaged or was changed at entry {n}.");
    let clean = std::fs::read(&mid).unwrap();
    edit_line(&mid, 2, "\"revision\":2", "\"revision\":3");
    assert_eq!(entry(&r), damaged(5));
    std::fs::write(&mid, &clean).unwrap();
    edit_line(
        &mid,
        1,
        "\"superseded_last_seq\":3",
        "\"superseded_last_seq\":9",
    );
    assert_eq!(entry(&r), damaged(1));
    std::fs::write(&mid, &clean).unwrap();
    // The oldest file loses its last line: still a valid chain, but not the link's end.
    let text = std::fs::read_to_string(&oldest).unwrap();
    let kept: Vec<&str> = text.lines().take(2).collect();
    std::fs::write(&oldest, format!("{}\n", kept.join("\n"))).unwrap();
    assert_eq!(entry(&r), damaged(4));
}

/// Appends admin lines to the realm journal in one commit.
fn append(r: &Root, lines: Vec<(Event, Value)>) {
    let mut store = open_store(&r.paths.store(&r.id), &r.id, OpenMode::Admin).unwrap();
    let mut jf = JournalFile::open(&r.paths.realm_journal(&r.id)).unwrap();
    let mut c = CommitCtx {
        journal: &mut jf,
        realm_id: &r.id,
        witness_dir: &r.paths.witness_dir(),
        clock: &Fixed,
        actor: Actor::System,
    };
    let op = OpCommit {
        name: "test",
        store_effects: &|_| Ok(()),
        admin_lines: lines.into_iter().map(|(e, s)| (e, s, json!({}))).collect(),
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    commit(&mut c, &mut store, Some(op)).unwrap();
    store.checkpoint_truncate().unwrap();
}

fn with_cut(r: &Root, until: u64) -> Result<Coverage, NbmError> {
    let a = json!({"realm": "shop", "replay_until_seq": until});
    check(&r.paths, &r.id, "shop", &serde_json::from_value(a).unwrap())
}

fn conflict_at(e: &NbmError, field: &str) {
    assert_eq!(
        (e.code, e.field.as_deref()),
        (ErrorCode::Conflict, Some(field)),
        "{}",
        e.message
    );
}

#[test]
fn snapshot_after_the_cut_is_refused() {
    let r = root(true);
    let e = with_cut(&r, r.attested.seq - 1).unwrap_err();
    conflict_at(&e, "/args/replay_until_seq");
    // The snapshot.taken line (`r.head`) places the copy, not the head it attests.
    assert_eq!(with_cut(&r, r.head.seq).unwrap().start, Some(r.attested));
}

#[test]
fn snapshot_attesting_the_cut_but_taken_after_it_is_refused() {
    let r = root(true);
    let e = with_cut(&r, r.attested.seq).unwrap_err();
    conflict_at(&e, "/args/replay_until_seq");
    assert!(e.message.contains("taken at entry 3"), "{}", e.message);
}

#[test]
fn unplaced_store_with_a_cut_is_refused_with_or_without_the_gap() {
    let r = root(false);
    conflict_at(
        &with_cut(&r, r.head.seq).unwrap_err(),
        "/args/replay_until_seq",
    );
    let a = json!({"realm": "shop", "replay_until_seq": r.head.seq, "accept_journal_gap": true});
    let e = check(&r.paths, &r.id, "shop", &serde_json::from_value(a).unwrap()).unwrap_err();
    conflict_at(&e, "/args/replay_until_seq");
}

#[test]
fn unplaced_store_after_an_earlier_cut_needs_the_last_sealed_generation() {
    let r = root(false);
    let rejected = json!({"after_seq": 1, "rejected": []});
    append(&r, vec![(Event::JournalRejected, rejected)]);
    conflict_at(&run(&r, true).unwrap_err(), "/args/realm");
    // The raw copy carries generation [1; 32]: the one the witness recorded at the last seal.
    nbm_journal::write_gen(&r.paths.witness_dir(), &r.id, [1; 32]).unwrap();
    assert_eq!(run(&r, true).unwrap().mode, Mode::Gap);
}

#[test]
fn missing_witness_head_beside_the_realms_files_is_a_gap() {
    let r = root(true);
    let head = nbm_journal::witness_head_path(&r.paths.witness_dir(), &r.id);
    std::fs::remove_file(head).unwrap();
    // A rebuilt box: no witness files at all.
    assert_eq!(run(&r, false).unwrap().mode, Mode::Complete);
    nbm_journal::write_gen(&r.paths.witness_dir(), &r.id, [1; 32]).unwrap();
    let (msg, _) = refusal(&r);
    assert!(msg.contains("witness head of shop is missing"), "{msg}");
    let c = run(&r, true).unwrap();
    assert_eq!((c.mode, c.start), (Mode::Gap, Some(r.attested)));
}

#[test]
fn snapshot_between_an_earlier_cut_and_its_seal_is_refused() {
    let r = root(true);
    let cut = r.attested.seq - 1;
    let rejected = json!({"after_seq": cut, "rejected": []});
    append(&r, vec![(Event::JournalRejected, rejected)]);
    let e = run(&r, false).unwrap_err();
    assert_eq!(
        (e.code, e.field.as_deref()),
        (ErrorCode::Conflict, Some("/args/realm"))
    );
    assert!(e.message.contains("between the cut"), "{}", e.message);
}

#[test]
fn snapshot_taken_at_an_earlier_cut_is_accepted() {
    let r = root(true);
    let rejected = json!({"after_seq": r.head.seq, "rejected": []});
    append(&r, vec![(Event::JournalRejected, rejected)]);
    assert_eq!(run(&r, false).unwrap().start, Some(r.attested));
}

#[test]
fn snapshot_attesting_an_earlier_cut_but_taken_after_it_is_refused() {
    let r = root(true);
    let rejected = json!({"after_seq": r.attested.seq, "rejected": []});
    append(&r, vec![(Event::JournalRejected, rejected)]);
    conflict_at(&run(&r, false).unwrap_err(), "/args/realm");
}

#[test]
fn recorded_members_compare_only_at_this_digest_version() {
    let d = [3u8; 32];
    assert!(!content_changed("shop", &content_detail(&d), &d).unwrap());
    assert!(content_changed("shop", &content_detail(&[4; 32]), &d).unwrap());
    let newer = json!({"v": content::MEMBER_DIGEST_VERSION + 1, "sha256": hex32(&d)});
    let e = content_changed("shop", &newer, &d).unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert!(e.message.contains("can't check"), "{}", e.message);
}

#[test]
fn an_unflushed_refusal_names_free_space_when_flushing_is_stopped_for_it() {
    let stopped = unflushed_refusal("shop", true);
    assert_eq!(stopped.field.as_deref(), Some("/args/accept_journal_gap"));
    assert!(stopped.fix.contains("Free space"), "{}", stopped.fix);
    assert!(stopped.fix.contains("128 MiB"), "{}", stopped.fix);
    let plain = unflushed_refusal("shop", false);
    assert!(!plain.fix.contains("Free space"), "{}", plain.fix);
}

#[test]
fn an_integrity_check_out_of_time_blames_the_disk_not_the_store() {
    let r = root(true);
    let c = rusqlite::Connection::open(r.paths.store(&r.id)).unwrap();
    let tx = c.unchecked_transaction().unwrap();
    for n in 0..3000u32 {
        tx.execute(
            "INSERT INTO users VALUES (?1, ?2, ?3, 'active', 0, 1, 1)",
            rusqlite::params![
                format!("fat{n:023}"),
                (u128::from(n) | (1 << 120)).to_be_bytes().to_vec(),
                "n".repeat(1200)
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    drop(c);
    let e = store_read(&r.paths, &r.id, "shop", false, Duration::from_nanos(1)).unwrap_err();
    assert_eq!(e.code, ErrorCode::ExportTooSlow, "{e:?}");
    assert_eq!(e.field.as_deref(), Some("/args/realm"));
    assert!(e.message.contains("bytes"), "{}", e.message);
    assert!(
        e.message.contains("does not mean the store is damaged"),
        "{}",
        e.message
    );
    store_meta(&r.paths, &r.id, "shop").unwrap();
}

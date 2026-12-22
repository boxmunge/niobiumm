//! The journal line schemas against lines the real writers produce, plus refusals.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
use nbm_journal::{
    commit, Actor, CommitCtx, Event, InstanceJournal, IntentExtra, JournalFile, JournalLine,
    OpCommit, Origin,
};
use nbm_store::{create_store, open_store, outbox, Head, OpenMode, StoreError};
use nbm_testkit::journal::JournalKind::{Instance, Realm};
use nbm_testkit::journal::{assert_file_valid, assert_line_valid, check_file, line_errors};
use nbm_types::{Clock, Host, RealmId, RealmSlug};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const RID: &str = "rlm_01jf0000000000000000000000";
const UID: &str = "01jf0000000000000000000001";
const ULID2: &str = "01jf0000000000000000000002";
const NOW: i64 = 1_766_140_800;
const H: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KID: &str = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWo";

struct Clk;
impl Clock for Clk {
    fn now(&self) -> i64 {
        NOW
    }
}

fn rid() -> RealmId {
    RealmId::parse(RID).unwrap()
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn events_of(path: &Path) -> BTreeSet<String> {
    read_lines(path)
        .iter()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["event"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn admin_lines() -> Vec<(Event, Value, Value)> {
    vec![
        (
            Event::RealmCreated,
            json!({"slug": "shop", "auth_host": "auth.example.com"}),
            json!({}),
        ),
        (
            Event::RealmApplied,
            json!({"revision": 1, "config": {
                "realm": {"limits": {"ceremonies_per_ip": 50}},
                "roles": [],
                "clients": [{"kind": "app", "enrolment": {"roles": [], "name_hint": true}}]
            }}),
            json!({}),
        ),
        (Event::RolePurged, json!({"role": "member"}), json!({})),
        (
            Event::ClientSecretRotated,
            json!({"client_id": "cl_01jf0000000000000000000000"}),
            json!({}),
        ),
        (Event::KeysRotated, json!({"active_kid": KID}), json!({})),
        (
            Event::SnapshotTaken,
            json!({"generation_sha256": H, "head": {"seq": 3, "hash": H}}),
            json!({}),
        ),
        (
            Event::JournalRefused,
            json!({"count": 2, "reasons": {"bad_json": 2}}),
            json!({}),
        ),
        (
            Event::RestoreFinalised,
            json!({"restore_epoch": 1, "snapshot_head": {"seq": 0, "hash": H}}),
            json!({}),
        ),
        (
            Event::JournalRejected,
            json!({"after_seq": 4, "rejected": [5, 7]}),
            json!({}),
        ),
        // The admin-origin form of events front also stages (e.g. a member op).
        (Event::UserDisabled, json!({"user_id": UID}), json!({})),
        (
            Event::SessionEnded,
            json!({"user_id": UID, "sid": ULID2}),
            json!({}),
        ),
        (
            Event::FamilyRevoked,
            json!({"gid": ULID2, "reason": "member_disabled"}),
            json!({}),
        ),
        (
            Event::InviteVoided,
            json!({"invite_id": "inv_01jf0000000000000000000000"}),
            json!({}),
        ),
    ]
}

fn front_rows() -> Vec<(&'static str, Value)> {
    let user = json!({"user_id": UID});
    let cred = json!({"user_id": UID, "credential_id": "AAAAAAAAAAAAAAAAAAAA"});
    let role = json!({"user_id": UID, "role": "member"});
    vec![
        ("user.created", user.clone()),
        ("user.disabled", user.clone()),
        ("user.enabled", user.clone()),
        ("user.reinvited", user.clone()),
        ("credential.added", cred.clone()),
        ("credential.removed", cred),
        ("role.assigned", role.clone()),
        ("role.unassigned", role),
        ("realm_admin.granted", user.clone()),
        ("realm_admin.revoked", user.clone()),
        ("session.ended", json!({"user_id": UID, "sid": ULID2})),
        ("signout.everywhere", user),
        (
            "family.revoked",
            json!({"gid": ULID2, "reason": "reuse_detected"}),
        ),
        ("jti.denied", json!({"jti": ULID2})),
        (
            "invite.voided",
            json!({"invite_id": "inv_01jf0000000000000000000000"}),
        ),
    ]
}

/// A realm journal written by `commit()`: thirteen admin-origin lines, then fifteen front lines
/// (one per event front may stage), the last claimed by a client.
fn write_realm_journal(dir: &Path) -> PathBuf {
    let dir = dir.canonicalize().unwrap();
    let (store_path, witness) = (
        dir.join("data").join(format!("{RID}.sqlite")),
        dir.join("witness"),
    );
    std::fs::create_dir_all(&witness).unwrap();
    std::fs::create_dir_all(dir.join("data")).unwrap();
    create_store(&store_path, &rid(), [7; 32]).unwrap();
    let mut store = open_store(&store_path, &rid(), OpenMode::Admin).unwrap();
    let path = dir.join(format!("{RID}.jsonl"));
    let mut jf = JournalFile::create(&path).unwrap();
    let id = rid();
    let mut ctx = CommitCtx {
        journal: &mut jf,
        realm_id: &id,
        witness_dir: &witness,
        clock: &Clk,
        actor: Actor::Socket("operator:test"),
    };
    let effects = |_: &rusqlite::Transaction| -> Result<(), StoreError> { Ok(()) };
    let op = OpCommit {
        name: "test.op",
        store_effects: &effects,
        admin_lines: admin_lines(),
        intent_extra: IntentExtra::default(),
        after_intent: None,
        finalise: false,
        lines_from_effects: None,
    };
    commit(&mut ctx, &mut store, Some(op)).unwrap();
    for (i, (event, subject)) in front_rows().into_iter().enumerate() {
        let actor = if i == 14 {
            json!({"kind": "client", "id": "cl_01jf0000000000000000000000"})
        } else {
            json!({"kind": "user", "id": UID})
        };
        let row = json!({"event": event, "subject": subject, "claimed_at": NOW - 1, "claimed_actor": actor});
        store
            .write_tx(|tx| outbox::stage(tx, &serde_json::to_vec(&row).unwrap()).map(|_| ()))
            .unwrap();
    }
    commit(&mut ctx, &mut store, None).unwrap();
    path
}

fn started_line(prev: Head, subject: Value) -> JournalLine {
    JournalLine::seal(
        prev,
        NOW,
        Origin::Admin,
        &rid(),
        Event::JournalStarted,
        subject,
        Actor::System.to_value(),
        json!({}),
    )
    .unwrap()
}

/// A journal re-anchored onto `old`'s head.
fn write_reanchored(dir: &Path, old: &Path) -> PathBuf {
    let head = JournalFile::verify_chain(old).unwrap();
    let path = dir.join("reanchored.jsonl");
    let subject = json!({
        "superseded_file": "journal.jsonl.superseded-1",
        "superseded_last_seq": head.seq,
        "superseded_last_hash": nbm_types::Sha256Hex::from_bytes(&head.hash).as_str(),
    });
    let mut jf = JournalFile::create(&path).unwrap();
    jf.append(&[started_line(head, subject)]).unwrap();
    path
}

fn write_instance_journal(dir: &Path) -> PathBuf {
    let path = dir.join("instance.jsonl");
    let mut j = InstanceJournal::create(&path).unwrap();
    let slug = RealmSlug::parse("shop").unwrap();
    let host = Host::parse("auth.example.com").unwrap();
    j.append_created(NOW, &Actor::Socket("operator:test"), &rid(), &slug, &host)
        .unwrap();
    j.append_tombstoned(NOW + 1, &Actor::System, &rid())
        .unwrap();
    path
}

#[test]
fn every_event_the_journal_can_write_validates() {
    let d = tempfile::tempdir().unwrap();
    let realm = write_realm_journal(d.path());
    assert_eq!(assert_file_valid(&realm, Realm), 28);
    let lines = read_lines(&realm);
    let origins: BTreeSet<String> = lines
        .iter()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["origin"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(origins.len(), 2, "both origins are exercised");
    for l in &lines {
        assert_line_valid(Realm, l.as_bytes());
    }

    let reanchored = write_reanchored(d.path(), &realm);
    assert_eq!(assert_file_valid(&reanchored, Realm), 29);

    // The no-predecessor form: all links null, seq 1, zero prev.
    let nulls = d.path().join("nulls.jsonl");
    let subject =
        json!({"superseded_file": null, "superseded_last_seq": null, "superseded_last_hash": null});
    JournalFile::create(&nulls)
        .unwrap()
        .append(&[started_line(
            Head {
                seq: 0,
                hash: [0; 32],
            },
            subject,
        )])
        .unwrap();
    assert_eq!(assert_file_valid(&nulls, Realm), 1);

    let instance = write_instance_journal(d.path());
    assert_eq!(assert_file_valid(&instance, Instance), 2);

    let mut seen = BTreeSet::new();
    for p in [&realm, &reanchored, &nulls, &instance] {
        seen.extend(events_of(p));
    }
    let all: BTreeSet<String> = Event::ALL.iter().map(|e| e.as_str().to_owned()).collect();
    assert_eq!(
        seen, all,
        "an event with no covering line has no conformance proof"
    );
}

fn sample_line(kind: &str) -> Value {
    let d = tempfile::tempdir().unwrap();
    let realm = write_realm_journal(d.path());
    let lines = read_lines(&realm);
    let pick = |event: &str| -> Value {
        lines
            .iter()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .find(|v| v["event"] == event)
            .unwrap()
    };
    match kind {
        "applied" => pick("realm.applied"),
        "front" => pick("role.assigned"),
        "started" => {
            let p = write_reanchored(d.path(), &realm);
            serde_json::from_str(&read_lines(&p)[0]).unwrap()
        }
        "instance" => {
            let p = write_instance_journal(d.path());
            serde_json::from_str(&read_lines(&p)[0]).unwrap()
        }
        _ => unreachable!(),
    }
}

fn refused(kind: nbm_testkit::journal::JournalKind, line: &Value, why: &str) {
    assert!(
        !line_errors(kind, line).is_empty(),
        "{why} must be refused: {line}"
    );
}

#[test]
fn schema_refuses_what_the_journal_refuses() {
    let applied = sample_line("applied");
    assert!(line_errors(Realm, &applied).is_empty());

    let mut l = applied.clone();
    l.as_object_mut().unwrap().remove("actor");
    refused(Realm, &l, "a missing actor");
    let mut l = applied.clone();
    l["extra"] = json!(1);
    refused(Realm, &l, "an extra member");
    let mut l = applied.clone();
    l["jv"] = json!(2);
    refused(Realm, &l, "jv 2");
    let mut l = applied.clone();
    l["hash"] = json!(applied["hash"]
        .as_str()
        .unwrap()
        .replace('a', "A")
        .replace('b', "B")
        .replace('c', "C")
        .replace('d', "D")
        .replace('e', "E")
        .replace('f', "F"));
    l["prev"] = json!(H.to_uppercase());
    refused(Realm, &l, "upper-case hex");
    let mut l = applied.clone();
    l["origin"] = json!("front");
    l["actor"] = json!({"kind": "front"});
    l["details"] = json!({"claimed": {"at": 1, "actor": {"kind": "system"}}});
    refused(Realm, &l, "front origin on realm.applied");

    let mut l = sample_line("started");
    assert!(line_errors(Realm, &l).is_empty());
    l["subject"]["superseded_last_hash"] = Value::Null;
    refused(Realm, &l, "journal.started with mixed nulls");
    let mut l = sample_line("started");
    l["subject"]["superseded_file"] = json!("a/b");
    refused(Realm, &l, "a path as superseded_file");

    let inst = sample_line("instance");
    assert!(line_errors(Instance, &inst).is_empty());
    let mut l = inst.clone();
    l["origin"] = json!("front");
    refused(Instance, &l, "an instance line with origin front");
    refused(
        Realm,
        &inst,
        "an instance-subject realm.created in a realm journal",
    );
    let front = sample_line("front");
    assert!(line_errors(Realm, &front).is_empty());
    let mut l = front.clone();
    l["details"] = json!({});
    refused(Realm, &l, "a front line without claims");
}

/// Writes `lines` to a file under `dir` and checks it.
fn check_lines(dir: &Path, lines: &[String]) -> Result<u64, String> {
    let p = dir.join("mutated.jsonl");
    std::fs::write(
        &p,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .unwrap();
    check_file(&p, Realm)
}

fn mutated(f: impl FnOnce(&mut Vec<String>)) -> String {
    let d = tempfile::tempdir().unwrap();
    let mut lines = read_lines(&write_realm_journal(d.path()));
    assert!(check_lines(d.path(), &lines).is_ok());
    f(&mut lines);
    check_lines(d.path(), &lines).unwrap_err()
}

#[test]
fn prose_checker_catches_chain_breaks() {
    let e = mutated(|l| l[3] = l[3].replace("operator:test", "operator:evil"));
    assert!(e.contains("hash is not sha256"), "{e}");
    let e = mutated(|l| {
        l.remove(4);
    });
    assert!(e.contains("seq is 6, expected 5"), "{e}");
    // A wrong prev with the hash recomputed so only the chain link is wrong.
    let e = mutated(|l| {
        let mut v: Value = serde_json::from_str(&l[5]).unwrap();
        v["prev"] = json!(H);
        v.as_object_mut().unwrap().remove("hash");
        let h = nbm_journal::chain_hash(&[0xaa; 32], &v);
        v["hash"] = json!(nbm_types::Sha256Hex::from_bytes(&h).as_str());
        l[5] = String::from_utf8(nbm_types::canonical_json(&v)).unwrap();
    });
    assert!(e.contains("prev is not the previous line's hash"), "{e}");
    // Non-canonical key order: `hash` moved to the front.
    let e = mutated(|l| {
        let s = &l[2];
        let at = s.find("\"hash\":").unwrap();
        let member = s[at..at + 7 + 66 + 1].to_owned();
        let rest = format!("{}{}", &s[..at], &s[at + member.len()..]);
        l[2] = format!("{{{member}{}", &rest[1..]);
    });
    assert!(e.contains("not canonically serialised"), "{e}");
}

#[test]
fn reanchored_journal_validates() {
    let d = tempfile::tempdir().unwrap();
    let old = write_realm_journal(d.path());
    let new = write_reanchored(d.path(), &old);
    let first: Value = serde_json::from_str(&read_lines(&new)[0]).unwrap();
    assert_eq!(first["event"], "journal.started");
    assert_eq!(first["seq"], 29);
    assert_eq!(assert_file_valid(&new, Realm), 29);
    // The anchor is part of the rule: a first line with the wrong prev is refused.
    let mut bad = first.clone();
    bad["prev"] = json!(H);
    let bad_hash = nbm_journal::chain_hash(&[0xaa; 32], &{
        let mut v = bad.clone();
        v.as_object_mut().unwrap().remove("hash");
        v
    });
    bad["hash"] = json!(nbm_types::Sha256Hex::from_bytes(&bad_hash).as_str());
    let p = d.path().join("bad.jsonl");
    std::fs::write(
        &p,
        format!(
            "{}\n",
            String::from_utf8(nbm_types::canonical_json(&bad)).unwrap()
        ),
    )
    .unwrap();
    assert!(check_file(&p, Realm)
        .unwrap_err()
        .contains("the first line must have seq 29"));
}

#[test]
fn blank_lines_and_empty_files_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let lines = read_lines(&write_realm_journal(d.path()));
    let mut with_blank = lines.clone();
    with_blank.insert(3, String::new());
    assert!(check_lines(d.path(), &with_blank)
        .unwrap_err()
        .contains("blank line"));
    let p = d.path().join("empty.jsonl");
    std::fs::write(&p, b"").unwrap();
    assert!(check_file(&p, Realm).unwrap_err().contains("empty"));
}

#[test]
fn schema_bounds_and_slug_rules() {
    let mut l = sample_line("applied");
    l["at"] = json!(9_223_372_036_854_775_808_u64);
    refused(Realm, &l, "an at beyond i64");
    let created = sample_line("instance");
    for bad in ["a--b", "shop-", "admin"] {
        let mut l = created.clone();
        l["subject"]["slug"] = json!(bad);
        refused(Instance, &l, bad);
    }
}

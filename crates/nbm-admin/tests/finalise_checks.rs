#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::string_slice
)]
//! `restore.finalise` gating and checks 1–3 (contract §6.20, §9.3; spec §11 tests 10, 11,
//! 14, 15, 21, 23, 26; R37): every refusal names its field and changes nothing.
mod common;
use common::apply::*;
use common::restore::*;
use common::{rid, Env};
use nbm_store::witness::parse_hex32;
use nbm_store::Head;
use serde_json::{json, Value};
use std::path::Path;

const INTEGRITY: &str = "The restored store of shop failed its integrity check.";
const NO_JOURNAL: &str = "Realm shop has no revocation journal, so revocations made after this backup can't be re-applied.";
const NO_ATTESTED: &str =
    "The restored store of shop has no attested journal head (a raw copy, not an export.snapshot).";
const NOT_CONTAINED: &str = "The revocation journal of shop doesn't contain the restored store's attested head (a journal older than the backup, or a head no snapshot recorded).";
const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const GAP_FIX: &str = "Put back the newest off-box copy of the journal, or confirm that revocations after this backup was taken can't be re-applied and run finalise with accept_journal_gap.";

fn damaged(n: u64) -> String {
    format!("The revocation journal for shop is damaged or was changed at entry {n}.")
}

/// Calls finalise and asserts the refusal `(code, field, message)`, that nothing of the
/// realm changed and that no intent was written. Returns the refusal.
async fn refused_with(r: &Restored, id: &str, args: Value, want: (&str, &str, &str)) -> Value {
    let before = root_digest(&r.env, id);
    let v = finalise(&r.admin, args).await;
    let (code, field) = refused(&v);
    let got = (
        code.as_str(),
        field.as_deref(),
        v["error"]["message"].as_str().unwrap(),
    );
    assert_eq!(got, (want.0, Some(want.1), want.2), "{v}");
    assert_eq!(root_digest(&r.env, id), before);
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    v
}

fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn write_lines(path: &Path, l: &[String]) {
    std::fs::write(path, l.iter().map(|s| format!("{s}\n")).collect::<String>()).unwrap();
}

fn last_seq(path: &Path) -> u64 {
    let l = lines(path);
    serde_json::from_str::<Value>(l.last().unwrap()).unwrap()["seq"]
        .as_u64()
        .unwrap()
}

/// Drops the journal's last `n` lines; with `witness`, the witness head follows.
fn truncate(e: &Env, id: &str, n: usize, witness: bool) {
    let path = e.journal_path(id);
    let mut l = lines(&path);
    l.truncate(l.len() - n);
    write_lines(&path, &l);
    if witness {
        let last: Value = serde_json::from_str(l.last().unwrap()).unwrap();
        let head = Head {
            seq: last["seq"].as_u64().unwrap(),
            hash: parse_hex32(last["hash"].as_str().unwrap()).unwrap(),
        };
        nbm_journal::write_head(&e.lib("witness"), &rid(id), head).unwrap();
    }
}

#[tokio::test]
async fn finalise_on_ready_realm_conflicts() {
    let l = live().await;
    shop(&l).await;
    let v = finalise(&l.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused(&v), ("conflict".into(), Some("/args/realm".into())));
    assert_eq!(
        v["error"]["message"],
        "Realm shop isn't waiting for a restore to be finalised."
    );
}

#[tokio::test]
async fn a_second_finalise_of_a_finalised_realm_is_refused_and_changes_nothing() {
    let l = live().await;
    let id = shop(&l).await;
    let r = ok(
        "export.snapshot",
        &l.admin
            .call("export.snapshot", json!({"realm": "shop"}))
            .await,
    );
    let snap = l
        .env
        .lib(&format!("export/{}", r["file"].as_str().unwrap()));
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    refused_with(
        &r,
        &id,
        json!({"realm": "shop"}),
        (
            "conflict",
            "/args/realm",
            "Realm shop isn't waiting for a restore to be finalised.",
        ),
    )
    .await;
}

#[tokio::test]
async fn replay_until_seq_zero_invalid() {
    let l = live().await;
    shop(&l).await;
    let v = finalise(&l.admin, json!({"realm": "shop", "replay_until_seq": 0})).await;
    let want = (
        "invalid_value".into(),
        Some("/args/replay_until_seq".into()),
    );
    assert_eq!(refused(&v), want);
}

#[tokio::test]
async fn finalise_tombstoned_realm_refused() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let t = json!({"realm": "shop", "confirm": "shop"});
    ok("realm.tombstone", &l.admin.call("realm.tombstone", t).await);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let msg = "The realm `shop` was retired and its name can never be used again.";
    let want = ("realm_tombstoned", "/args/realm", msg);
    refused_with(&r, &id, json!({"realm": "shop"}), want).await;
}

/// An instance journal put back from before the tombstone forgets it; the head the
/// tombstone returned catches that.
#[tokio::test]
async fn instance_journal_older_than_the_expected_head_refused() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let older = std::fs::read(l.env.lib("journal/instance.jsonl")).unwrap();
    let t = json!({"realm": "shop", "confirm": "shop"});
    let done = ok("realm.tombstone", &l.admin.call("realm.tombstone", t).await);
    let head = done["instance_journal_head"].clone();
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        std::fs::write(e.lib("journal/instance.jsonl"), &older).unwrap();
    })
    .await;
    let msg = format!("The instance journal doesn't hold entry {} that the control plane last saw, so a realm tombstoned or created since may be missing from it.", head["seq"]);
    let want = ("conflict", "/args/expected_instance_head", msg.as_str());
    let a = json!({"realm": "shop", "expected_instance_head": head});
    refused_with(&r, &id, a, want).await;
}

#[tokio::test]
async fn damaged_chain_refused_nothing_changes() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        let path = e.journal_path(&id);
        let mut l = lines(&path);
        // Line 3 is `client.secret_rotated`: change one character of its client id.
        let line: Value = serde_json::from_str(&l[2]).unwrap();
        let g = line["subject"]["client_id"].as_str().unwrap();
        let last = if g.ends_with('0') { "1" } else { "0" };
        let flipped = format!("{}{last}", &g[..g.len() - 1]);
        l[2] = l[2].replacen(g, &flipped, 1);
        write_lines(&path, &l);
    })
    .await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    refused_with(&r, &id, args, ("conflict", "/args/realm", &damaged(3))).await;
}

/// `shop` with a snapshot taken and the journal moved on by two lines after it.
async fn snapshot_then_two_lines() -> (Live, String, std::path::PathBuf) {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    // Export names carry the second they were taken, so a second export in the same second
    // is refused as a conflict; each further snapshot waits for the next second.
    for _ in 0..2 {
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        snapshot(&l, "shop").await;
    }
    (l, id, snap)
}

#[tokio::test]
async fn truncated_journal_detected_by_witness() {
    let (l, id, snap) = snapshot_then_two_lines().await;
    let witness_seq = last_seq(&l.env.journal_path(&id));
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        truncate(e, &id, 2, false)
    })
    .await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    let want = damaged(witness_seq);
    refused_with(&r, &id, args, ("conflict", "/args/realm", &want)).await;
}

#[tokio::test]
async fn journal_and_witness_rewritten_detected_by_expected_head() {
    let (l, id, snap) = snapshot_then_two_lines().await;
    let x = ok(
        "journal.export",
        &l.admin.call("journal.export", json!({})).await,
    );
    let f = x["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["journal"] == id.as_str())
        .unwrap();
    let expected = json!({"seq": f["last_seq"], "hash": f["last_hash"]});
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        truncate(e, &id, 2, true)
    })
    .await;
    let args =
        json!({"realm": "shop", "expected_journal_head": expected, "accept_journal_gap": true});
    let msg = format!(
        "The revocation journal for shop doesn't match the last off-box copy at entry {}.",
        f["last_seq"]
    );
    let v = refused_with(
        &r,
        &id,
        args,
        ("conflict", "/args/expected_journal_head", &msg),
    )
    .await;
    assert_eq!(
        v["error"]["fix"],
        "Restore the journal from the newest off-box copy, then run finalise again."
    );
}

#[tokio::test]
async fn gap_refusals_without_accept() {
    let cases = [
        (Gap::RebuiltBox, NO_JOURNAL),
        (Gap::RawCopy, NO_ATTESTED),
        (Gap::ForgedAttested, NOT_CONTAINED),
    ];
    for (kind, msg) in cases {
        let (_l, r, id) = gap_case(kind).await;
        let want = ("conflict", "/args/accept_journal_gap", msg);
        let v = refused_with(&r, &id, json!({"realm": "shop"}), want).await;
        assert_eq!(v["error"]["fix"], GAP_FIX, "{kind:?}");
    }
    let (_l, r, id) = gap_case(Gap::Superseded).await;
    let before = root_digest(&r.env, &id);
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(
        refused(&v),
        ("conflict".into(), Some("/args/accept_journal_gap".into()))
    );
    let msg = v["error"]["message"].as_str().unwrap();
    let time = msg
        .strip_prefix("This backup of shop was taken before its revocation journal was re-anchored, so revocations between ")
        .and_then(|m| m.strip_suffix(" and the re-anchor are unknown."))
        .unwrap_or_else(|| panic!("{msg}"));
    assert!(time.len() == 20 && time.ends_with('Z'), "{time}");
    let fix = format!("Put back the newest off-box copy of the journal, or confirm that revocations after {time} can't be re-applied and run finalise with accept_journal_gap.");
    assert_eq!(v["error"]["fix"], fix.as_str());
    assert_eq!(root_digest(&r.env, &id), before);
}

#[tokio::test]
async fn snapshot_before_lost_superseded_file_is_gap() {
    let (_l, r, id) = gap_case(Gap::LostSuperseded).await;
    let want = ("conflict", "/args/accept_journal_gap", NOT_CONTAINED);
    refused_with(&r, &id, json!({"realm": "shop"}), want).await;
}

#[tokio::test]
async fn missing_journal_with_witness_head_is_damage() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let witness_seq = last_seq(&l.env.journal_path(&id));
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        std::fs::remove_file(e.journal_path(&id)).unwrap();
    })
    .await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    refused_with(
        &r,
        &id,
        args,
        ("conflict", "/args/realm", &damaged(witness_seq)),
    )
    .await;
}

/// Overwrites the head of the last page of `table` in the store at `path`.
fn damage_page(path: &Path, table: &str) {
    use std::io::{Seek, SeekFrom, Write};
    let c = rusqlite::Connection::open(path).unwrap();
    let (pageno, size): (i64, i64) = c
        .query_row(
            "SELECT max(pageno), (SELECT page_size FROM pragma_page_size) FROM dbstat WHERE name = ?1",
            [table],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    drop(c);
    assert!(pageno > 1, "damage must miss the header page");
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(u64::try_from((pageno - 1) * size).unwrap()))
        .unwrap();
    f.write_all(&[0xff; 64]).unwrap();
    f.sync_all().unwrap();
}

#[tokio::test]
async fn store_damaged_refused() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        damage_page(&e.store_path(&id), "audit");
    })
    .await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    refused_with(&r, &id, args, ("conflict", "/args/realm", INTEGRITY)).await;
}

#[tokio::test]
async fn audit_tail_forged_refused() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        rusqlite::Connection::open(e.store_path(&id))
            .unwrap()
            .execute_batch(
                "UPDATE audit SET details = '{\"forged\":true}' \
                 WHERE seq = (SELECT max(seq) FROM audit)",
            )
            .unwrap();
    })
    .await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    refused_with(&r, &id, args, ("conflict", "/args/realm", INTEGRITY)).await;
}

#[tokio::test]
async fn snapshot_of_other_realm_refused() {
    let l = live().await;
    let id = shop(&l).await;
    let blog = json!({"auth_host": "auth.example.com", "display_name": "Blog", "roles": ["admin"], "clients": []});
    ok("realm.apply", &l.apply(args("blog", 0, blog, None)).await);
    let snap = snapshot(&l, "blog").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    refused_with(&r, &id, args, ("conflict", "/args/realm", INTEGRITY)).await;
}

#[tokio::test]
async fn too_new_states_refuse_finalise() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        rusqlite::Connection::open(e.store_path(&id))
            .unwrap()
            .pragma_update(None, "user_version", 99)
            .unwrap();
    })
    .await;
    let msg = "Realm shop is store_too_new, so it can't be finalised.";
    refused_with(
        &r,
        &id,
        args.clone(),
        ("realm_not_ready", "/args/realm", msg),
    )
    .await;
    drop(r);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        let path = e.journal_path(&id);
        let mut l = lines(&path);
        let last = l.len() - 1;
        l[last] = l[last].replacen("\"jv\":1", "\"jv\":2", 1);
        write_lines(&path, &l);
    })
    .await;
    let msg = "Realm shop is journal_too_new, so it can't be finalised.";
    refused_with(&r, &id, args, ("realm_not_ready", "/args/realm", msg)).await;
}

/// Asserts finalise passed checks 1–3: with the signer stopped, it gets as far as the
/// signer check that follows them, and changes nothing.
async fn passes_checks(r: &Restored, id: &str, args: Value) {
    let msg = "The signer is not reachable, so restore.finalise can't replace the realm's keys";
    let before = root_digest(&r.env, id);
    let v = finalise(&r.admin, args).await;
    assert_eq!(refused(&v).0, "internal", "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().starts_with(msg),
        "{v}"
    );
    assert_eq!(root_digest(&r.env, id), before);
}

#[tokio::test]
async fn genuine_snapshot_passes_checks() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let x = ok(
        "journal.export",
        &l.admin.call("journal.export", json!({})).await,
    );
    let f = x["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["journal"] == id.as_str())
        .unwrap();
    let mut r = restore(&l.env, &id, &snap, Signer::Killable, |_| {}).await;
    r.kill_signer();
    passes_checks(&r, &id, json!({"realm": "shop"})).await;
    let head = json!({"seq": f["last_seq"], "hash": f["last_hash"]});
    passes_checks(
        &r,
        &id,
        json!({"realm": "shop", "expected_journal_head": head}),
    )
    .await;
    let zero = json!({"seq": 0, "hash": ZEROS});
    passes_checks(
        &r,
        &id,
        json!({"realm": "shop", "expected_journal_head": zero}),
    )
    .await;
    let bad = json!({"realm": "shop", "expected_journal_head": {"seq": 1, "hash": "ABC"}});
    let v = finalise(&r.admin, bad).await;
    let want = (
        "invalid_value".into(),
        Some("/args/expected_journal_head/hash".into()),
    );
    assert_eq!(refused(&v), want);
    assert_eq!(
        v["error"]["message"],
        "expected_journal_head.hash must be 64 lowercase hex digits."
    );
}

#[tokio::test]
async fn expected_head_with_missing_journal() {
    let (_l, r, id) = gap_case(Gap::RebuiltBox).await;
    let head = json!({"seq": 1, "hash": "1".repeat(64)});
    let args = json!({"realm": "shop", "expected_journal_head": head, "accept_journal_gap": true});
    let msg = "The revocation journal for shop doesn't match the last off-box copy at entry 1.";
    refused_with(
        &r,
        &id,
        args,
        ("conflict", "/args/expected_journal_head", msg),
    )
    .await;
    // The `{0, zeros}` sentinel matches any journal, a missing one included.
    let zero = json!({"seq": 0, "hash": ZEROS});
    let args = json!({"realm": "shop", "expected_journal_head": zero, "accept_journal_gap": true});
    let res = ok("restore.finalise", &finalise(&r.admin, args).await);
    assert_eq!(
        (&res["journal"], &res["configuration"]),
        (&json!("missing"), &json!("requires_apply"))
    );
    assert_eq!(res["revision"], 1);
    nbm_testkit::view::assert_consistent(&r.env.root, &id);
}

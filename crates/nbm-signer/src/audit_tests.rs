use super::*;
use std::fs;

fn sig(sub: &str, jti: Option<&str>) -> Signature {
    Signature {
        realm_id: "rlm_x".into(),
        kind: "access_token",
        sub: sub.into(),
        aud: "app".into(),
        kid: "k1".into(),
        caller_uid: 64101,
        jti: jti.map(Into::into),
    }
}

fn lines(path: &std::path::Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn repeats_of_one_key_are_counted_into_one_summary_line() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    let mut log = AuditLog::open(path.clone(), Policy::DEFAULT, 0).unwrap();
    for i in 0..1_000 {
        log.record(100 + i / 10, &sig("u1", Some("j"))).unwrap();
    }
    log.record(150, &sig("u2", None)).unwrap();
    assert_eq!(
        lines(&path).len(),
        2,
        "only the first line of each key so far"
    );
    // The next signature after the window closes writes the summary, then a new full line.
    log.record(700, &sig("u1", Some("j2"))).unwrap();
    let got = lines(&path);
    assert_eq!(got.len(), 4, "{got:?}");
    assert_eq!(got[0]["jti"], "j");
    assert_eq!(got[1]["sub"], "u2");
    // The sweep closed u1's window (999 repeats) and u2's (nothing to summarise).
    assert_eq!(got[2]["repeats"], 999);
    assert_eq!(
        (got[2]["window_start"].as_i64(), got[2]["at"].as_i64()),
        (Some(100), Some(199))
    );
    assert_eq!(got[3]["jti"], "j2");
}

/// Every signature, counted from the lines: a full line is one, a summary or count line
/// adds its `repeats`.
fn signatures(lines: &[Value]) -> u64 {
    lines
        .iter()
        .filter(|l| l.get("event").is_none())
        .map(|l| l.get("repeats").map_or(1, |r| r.as_u64().unwrap()))
        .sum()
}

/// Every line of the audit's files (not the held file).
fn all_lines(dir: &std::path::Path) -> Vec<Value> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_name().to_string_lossy().starts_with("a.jsonl") {
            out.extend(lines(&e.path()));
        }
    }
    out
}

const SMALL: Policy = Policy {
    max_bytes: 400,
    max_generations: 3,
    reserved_generations: 2,
    retain_secs: 1_000,
};

#[test]
fn a_full_detail_share_counts_signatures_and_signing_continues() {
    let d = tempfile::tempdir().unwrap();
    let mut log = AuditLog::open(d.path().join("a.jsonl"), SMALL, 0).unwrap();
    for at in 0..200 {
        log.record(at, &sig(&format!("u{at}"), Some("j"))).unwrap();
    }
    assert!(log.counts_only(199));
    log.flush(200);
    let got = all_lines(d.path());
    assert_eq!(signatures(&got), 200, "{got:?}");
    assert!(got.iter().any(|l| l["event"] == "audit.counting_only"));
    let counted: Vec<&Value> = got
        .iter()
        .filter(|l| l["detail"] == "counts_only")
        .collect();
    assert_eq!(counted.len(), 1, "{got:?}");
    assert!(counted[0].get("sub").is_none());
    // The first signature of the count window is still written in full.
    let first = counted[0]["window_start"].as_i64().unwrap();
    assert!(got
        .iter()
        .any(|l| l["at"] == first && l["sub"] == format!("u{first}")));
}

#[test]
fn detail_resumes_once_the_oldest_records_age_out() {
    let d = tempfile::tempdir().unwrap();
    let mut log = AuditLog::open(d.path().join("a.jsonl"), SMALL, 0).unwrap();
    let mut at = 0;
    while !log.counts_only(at) {
        log.record(at, &sig(&format!("u{at}"), None)).unwrap();
        at += 1;
    }
    log.record(2_000, &sig("late", None)).unwrap();
    assert!(!log.counts_only(2_000));
    let got = all_lines(d.path());
    assert!(got.iter().any(|l| l["event"] == "audit.detail_resumed"));
    assert!(got.iter().any(|l| l["sub"] == "late"));
}

#[test]
fn open_windows_are_written_when_the_signer_stops() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    let mut log = AuditLog::open(path.clone(), Policy::DEFAULT, 0).unwrap();
    for i in 0..5 {
        log.record(100 + i, &sig("u1", None)).unwrap();
    }
    assert_eq!(lines(&path).len(), 1);
    log.flush(110);
    let got = lines(&path);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[1]["repeats"], 4);
    assert_eq!(signatures(&got), 5);
}

/// Makes `path` unwritable by putting a link to a missing directory in its place;
/// returns where the file went.
fn block(path: &std::path::Path) -> std::path::PathBuf {
    let kept = path.with_extension("kept");
    fs::rename(path, &kept).unwrap();
    std::os::unix::fs::symlink(path.with_file_name("missing").join("x"), path).unwrap();
    kept
}

fn unblock(path: &std::path::Path, kept: &std::path::Path) {
    fs::remove_file(path).unwrap();
    fs::rename(kept, path).unwrap();
}

#[test]
fn a_failed_summary_write_keeps_the_window_counted() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    let mut log = AuditLog::open(path.clone(), Policy::DEFAULT, 0).unwrap();
    for i in 0..6 {
        log.record(100 + i, &sig("u1", None)).unwrap();
    }
    let kept = block(&path);
    // The sweep finds u1's window over but can't write its summary: this signature is
    // refused, and the 5 repeats already released stay counted.
    assert!(log.record(800, &sig("u2", None)).is_err());
    unblock(&path, &kept);
    log.flush(900);
    let got = lines(&path);
    assert_eq!(signatures(&got), 6, "{got:?}");
}

#[test]
fn counts_are_written_every_checkpoint_while_their_window_runs() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    // Detail stays full for the whole test, and the reserved share has room.
    let policy = Policy {
        max_bytes: 400,
        max_generations: 12,
        reserved_generations: 10,
        retain_secs: 100_000,
    };
    let mut log = AuditLog::open(path.clone(), policy, 0).unwrap();
    let mut at = 0;
    let mut signed = 0;
    while !log.counts_only(at) {
        log.record(at, &sig(&format!("u{at}"), None)).unwrap();
        at += 1;
        signed += 1;
    }
    let start = at;
    // Well inside one count window, but past several checkpoints.
    while at < start + 2_000 {
        log.record(at, &sig(&format!("u{at}"), None)).unwrap();
        at += 30;
        signed += 1;
    }
    // Without a flush, only the last checkpoint's counts are still in memory.
    let written = signatures(&all_lines(d.path()));
    let since = (crate::audit_counts::CHECKPOINT_SECS + SWEEP_EVERY_SECS) / 30;
    assert!(
        signed - written <= u64::try_from(since).unwrap() + 1,
        "{written} of {signed} written"
    );
    // A count that can't be written stays counted until it can.
    let kept = block(&path);
    assert!(log.record(at + 700, &sig("late", None)).is_err());
    unblock(&path, &kept);
    log.flush(at + 800);
    assert_eq!(signatures(&all_lines(d.path())), signed);
}

#[test]
fn repeats_survive_a_stop_without_flush() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    let mut log = AuditLog::open(path.clone(), Policy::DEFAULT, 100).unwrap();
    log.held.gap = std::time::Duration::ZERO;
    for i in 0..5 {
        log.record(100 + i, &sig("u1", None)).unwrap();
    }
    // The process ends here: no flush, no sweep.
    drop(log);
    assert_eq!(signatures(&all_lines(d.path())), 1);
    let mut log = AuditLog::open(path.clone(), Policy::DEFAULT, 200).unwrap();
    let got = all_lines(d.path());
    assert!(got
        .iter()
        .any(|l| l["event"] == "audit.counts_restored" && l["signatures"] == 4));
    log.sweep(200).unwrap();
    let got = all_lines(d.path());
    assert_eq!(signatures(&got), 5, "{got:?}");
    let restored = got.iter().find(|l| l["detail"] == "counts_only").unwrap();
    assert_eq!(
        (restored["window_start"].as_i64(), restored["at"].as_i64()),
        (Some(101), Some(104))
    );
    // Written once: a further start finds nothing held.
    drop(log);
    AuditLog::open(path, Policy::DEFAULT, 300).unwrap();
    assert_eq!(signatures(&all_lines(d.path())), 5);
}

#[test]
fn counts_survive_a_stop_while_every_file_is_full() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    let policy = Policy {
        retain_secs: 100_000,
        ..SMALL
    };
    let mut log = AuditLog::open(path.clone(), policy, 0).unwrap();
    log.held.gap = std::time::Duration::ZERO;
    let mut at = 0;
    let mut signed = 0_u64;
    // Count lines every checkpoint fill the reserved files too.
    while !log.files.refusing(Share::Reserved, at) {
        assert!(signed < 10_000, "the reserved files never filled");
        log.record(at, &sig(&format!("u{at}"), None)).unwrap();
        at += 30;
        signed += 1;
    }
    for _ in 0..50 {
        log.record(at, &sig(&format!("u{at}"), None)).unwrap();
        at += 30;
        signed += 1;
    }
    assert!(log.held.total() >= 50);
    drop(log);
    // Restarted while the files are still full: the counts are still held, not lost.
    let log = AuditLog::open(path.clone(), policy, at).unwrap();
    assert_eq!(signatures(&all_lines(d.path())) + log.held.total(), signed);
    drop(log);
    // Once the oldest records age out, they are written.
    let later = at + 200_000;
    let mut log = AuditLog::open(path, policy, later).unwrap();
    log.sweep(later).unwrap();
    assert_eq!(log.held.total(), 0);
}

#[test]
fn a_full_window_table_fits_its_memory_share() {
    let d = tempfile::tempdir().unwrap();
    let mut log = AuditLog::open(d.path().join("a.jsonl"), Policy::DEFAULT, 0).unwrap();
    let capacity = log.windows.capacity();
    // Keys as long as the claims allow: ULID subjects and client ids.
    for i in 0..MAX_WINDOWS + 100 {
        let mut s = sig(&format!("{i:026}"), None);
        s.aud = format!("cl_{i:026}");
        s.realm_id = format!("rlm_{:026}", 7);
        s.kid = "k".repeat(43);
        log.windows.insert(
            Key::of(&s),
            Window {
                first_at: 0,
                last_at: 0,
                repeats: 0,
            },
        );
        if log.windows.len() >= MAX_WINDOWS {
            break;
        }
    }
    assert_eq!(log.windows.capacity(), capacity, "the table never grows");
    // Slots (hashbrown keeps at most 7/8 full, rounded up to a power of two) plus each
    // key's four strings, with allocator rounding.
    let buckets = (capacity * 8 / 7).next_power_of_two();
    let slots = buckets * (std::mem::size_of::<(Key, Window)>() + 1);
    let strings = MAX_WINDOWS * 4 * 48;
    let bytes = slots + strings;
    // The signer's memory limit is 32 MiB; the table may use an eighth of it.
    assert!(bytes <= 4 * 1024 * 1024, "{bytes} bytes");
}

fn held_inode(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path.with_extension("held.json"))
        .unwrap()
        .ino()
}

/// Repeats of a key the held file already names are written to it at most every
/// `WRITE_GAP`; a new key is written before its signature returns. A kill inside the gap
/// loses only those repeats, never the key.
#[test]
fn held_counts_of_a_known_key_are_written_at_most_every_gap() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("a.jsonl");
    let mut log = AuditLog::open(path.clone(), Policy::DEFAULT, 100).unwrap();
    log.record(100, &sig("u1", None)).unwrap();
    // The first repeat: its key is new to the file, which is written before it returns.
    log.record(100, &sig("u1", None)).unwrap();
    let first = held_inode(&path);
    for _ in 0..200 {
        log.record(100, &sig("u1", None)).unwrap();
    }
    assert_eq!(held_inode(&path), first, "rewritten on every repeat");
    // Once the gap has passed, everything held is written.
    std::thread::sleep(crate::audit_held::WRITE_GAP);
    log.save_held().unwrap();
    assert_ne!(held_inode(&path), first);
    // A kill now loses nothing.
    drop(log);
    let log = AuditLog::open(path, Policy::DEFAULT, 200).unwrap();
    assert_eq!(log.held.total(), 201);
}

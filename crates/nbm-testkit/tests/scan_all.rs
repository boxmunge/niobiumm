#![allow(clippy::unwrap_used)]
use nbm_testkit::{Harness, Role};
use rusqlite::Connection;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

/// A stand-in for the binary: prints the JSON `listening` line, then a secret per role.
fn fake_bin(dir: &std::path::Path) -> String {
    let p = dir.join("fake-niobiumm");
    std::fs::write(
        &p,
        "#!/bin/sh\ncase \"$1\" in\n\
         front) echo '{\"event\":\"listening\",\"msg\":\"listening 127.0.0.1:1\"}'; echo 'nbmcs_FRONTSTDOUT'; echo 'nbmac_FRONTERR' >&2;;\n\
         signer) echo 'nbmrt_SIGNERERR' >&2;;\n\
         admin) echo 'nbmiv_ADMINERR' >&2;;\nesac\nexec sleep 60\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p.to_string_lossy().into_owned()
}

fn started(bin_dir: &std::path::Path) -> Harness {
    let mut h = Harness::new(&fake_bin(bin_dir));
    h.spawn_with(Role::Signer, &[], &[]);
    h.spawn_with(Role::Admin, &[], &[]);
    h.spawn(Role::Front, &[]);
    h
}

fn sources(h: &Harness) -> Vec<String> {
    h.scan_all().into_iter().map(|f| f.source).collect()
}

#[test]
fn scan_all_reports_a_secret_planted_in_each_source() {
    let bin_dir = tempfile::tempdir().unwrap();
    let mut h = started(bin_dir.path());
    // Front's stdout is drained into its log by a thread; wait for it.
    let until = Instant::now() + Duration::from_secs(10);
    while !h.log(Role::Front).contains("FRONTSTDOUT") || !h.log(Role::Signer).contains("SIGNERERR")
    {
        assert!(Instant::now() < until, "logs never filled");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::write(
        h.lib("keys/signer-audit.jsonl.1"),
        "{\"x\":\"nbmcs_INAUDITFILE\"}\n",
    )
    .unwrap();
    std::fs::write(
        h.lib("journal/rlm_x.jsonl"),
        "{\"jws\":\"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln\"}\n",
    )
    .unwrap();
    let db = Connection::open(h.lib("data/realms/rlm_x.sqlite")).unwrap();
    db.execute_batch(
        "CREATE TABLE audit (seq INTEGER, actor_kind TEXT, actor_id TEXT, event TEXT, target TEXT,
         source_ip TEXT, request_id TEXT, details TEXT);
         INSERT INTO audit VALUES (1,'user','u','login',NULL,NULL,NULL,'{\"c\":\"s3cr3t-audit-row\"}');",
    )
    .unwrap();
    drop(db);
    h.note_secret("s3cr3t-audit-row");

    let findings = h.scan_all();
    let src: Vec<&str> = findings.iter().map(|f| f.source.as_str()).collect();
    for want in [
        "signer log",
        "admin log",
        "front log",
        "keys/signer-audit.jsonl.1",
        "journal/rlm_x.jsonl",
        "audit of rlm_x.sqlite",
    ] {
        assert!(src.contains(&want), "no finding for {want}: {src:?}");
    }
    // Front's stdout and stderr are both in its log: two prefixes found.
    assert!(findings.iter().filter(|f| f.source == "front log").count() >= 2);
    let shown = format!("{findings:?}");
    for leaked in [
        "s3cr3t-audit-row",
        "FRONTSTDOUT",
        "FRONTERR",
        "SIGNERERR",
        "ADMINERR",
        "INAUDITFILE",
        "c2ln",
    ] {
        assert!(!shown.contains(leaked), "findings repeat {leaked}");
    }
    h.disarm_scan();
}

#[test]
fn scan_all_fails_on_a_missing_source_of_a_started_role() {
    let bin_dir = tempfile::tempdir().unwrap();
    let mut h = started(bin_dir.path());
    assert!(!sources(&h).is_empty());
    let keys = h.lib("keys");
    std::fs::remove_dir_all(&keys).unwrap();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.scan_all()));
    let msg = *r.unwrap_err().downcast::<String>().unwrap();
    assert!(msg.contains("keys"), "{msg}");
    std::fs::create_dir(&keys).unwrap();
    let log = h.log_path(Role::Admin);
    std::fs::remove_file(&log).unwrap();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.scan_all()));
    let msg = *r.unwrap_err().downcast::<String>().unwrap();
    assert!(msg.contains("admin.log"), "{msg}");
    h.disarm_scan();
}

#[test]
fn scan_all_skips_roles_that_never_started() {
    let h = Harness::new("unused");
    assert!(h.scan_all().is_empty());
}

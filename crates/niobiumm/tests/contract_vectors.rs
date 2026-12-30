//! The cookie-strip vectors (contract §7.1), the contract's version notes, and its freeze.
//!
//! The vectors are checked against the contract's tables by PARSING them, not by duplicating
//! the inputs in this file: a second copy would be a third place for the same strings to drift
//! apart, and the contract's own words win any difference.
#![allow(clippy::expect_used, clippy::panic)]
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn contract() -> String {
    std::fs::read_to_string(root().join("contract/v2/CONTRACT.md")).expect("read CONTRACT.md")
}

fn vectors() -> Value {
    let text = std::fs::read_to_string(root().join("contract/v2/vectors/cookie-strip.json"))
        .expect("read cookie-strip.json");
    serde_json::from_str(&text).expect("cookie-strip.json is JSON")
}

/// One §7.1 table row: its id and the backticked strings of its input cell, in order.
fn table_rows() -> Vec<(u64, Vec<String>)> {
    let text = contract();
    let (_, from) = text.split_once("### 7.1 ").expect("§7.1 exists");
    let (section, _) = from.split_once("\n## 8.").expect("§8 follows §7.1");
    section
        .lines()
        .filter_map(|line| {
            let mut cells = line.split('|').map(str::trim).skip(1);
            let id: u64 = cells.next()?.parse().ok()?;
            let input = cells.next().expect("a table row has an input cell");
            Some((id, backticked(input)))
        })
        .collect()
}

/// The code spans of a cell. The words `Cookie` and `Set-Cookie` name a header in the prose
/// of rows 8 and 12; they are not inputs.
fn backticked(cell: &str) -> Vec<String> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| *s != "Cookie" && *s != "Set-Cookie")
        .map(str::to_owned)
        .collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .expect("an array")
        .iter()
        .map(|s| s.as_str().expect("a string").to_owned())
        .collect()
}

#[test]
fn cookie_strip_vectors_match_contract_tables() {
    let rows = table_rows();
    let ids: Vec<u64> = rows.iter().map(|r| r.0).collect();
    assert_eq!(
        ids,
        (1..=14).collect::<Vec<_>>(),
        "§7.1 ids 1-14, once each"
    );
    let v = vectors();
    assert_eq!(v["source"], "contract/v2/CONTRACT.md §7.1");
    assert_eq!(
        strings(&v["strip_names"]),
        ["__Host-bm-gate", "__Host-bm-gate-txn"]
    );
    let (req, resp) = (v["request"].as_array(), v["response"].as_array());
    let (req, resp) = (req.expect("request"), resp.expect("response"));
    let mut seen = Vec::new();
    for vec in req.iter().chain(resp) {
        let id = vec["id"].as_u64().expect("an id");
        seen.push(id);
        assert!(
            !vec["note"].as_str().unwrap_or_default().is_empty(),
            "{id}: note"
        );
        let inputs = &rows.iter().find(|r| r.0 == id).expect("a table row").1;
        let got = if id <= 9 {
            strings(&vec["cookie_lines"])
        } else {
            // The table writes `Set-Cookie: <value>` for a single line and bare values for
            // the three-line row 12; the vector holds the value after the header name.
            let lines = strings(&vec["set_cookie"]);
            assert!(vec["browser_receives"].is_array(), "{id}");
            lines
        };
        let want: Vec<String> = inputs
            .iter()
            .map(|i| i.strip_prefix("Set-Cookie: ").unwrap_or(i).to_owned())
            .collect();
        assert_eq!(got, want, "vector {id}: input differs from the table");
    }
    assert_eq!(
        seen,
        (1..=14).collect::<Vec<_>>(),
        "each vector once, in order"
    );
    let by = |id: u64| req.iter().find(|v| v["id"] == id).expect("vector");
    for id in [1, 5] {
        assert_eq!(by(id)["app_pairs"], serde_json::json!([]));
    }
    assert_eq!(by(8)["app_pairs"], serde_json::json!(["a=1", "b=2"]));
    assert_eq!(by(8)["lines"], "separate_or_joined");
    assert_eq!(by(9)["app_pairs"], serde_json::json!(["a=\"x"]));
    assert_eq!(by(9)["never_parsable"], "__Host-bm-gate");
}

/// Every file under `contract/v2`, as `(path relative to contract/, SHA-256 hex)`, sorted.
fn contract_files() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("contract dir readable") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let base = root().join("contract");
    let mut paths = Vec::new();
    walk(&base.join("v2"), &mut paths);
    let mut files: Vec<(String, String)> = paths
        .iter()
        .map(|p| {
            let rel = p.strip_prefix(&base).expect("under contract/");
            let rel = rel.to_str().expect("a UTF-8 path").replace('\\', "/");
            let bytes = std::fs::read(p).expect("contract file readable");
            (rel, hex(&Sha256::digest(&bytes)))
        })
        .collect();
    files.sort();
    files
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The contract is frozen by `contract/FROZEN.sha256` (`sha256sum` format, paths relative to
/// `contract/`), not by a git tag: the check needs no history. A difference means the
/// contract changed, which is a new contract version: say so in CONTRACT.md's version notes
/// and replace the manifest with the one this test prints.
#[test]
fn contract_matches_its_frozen_manifest() {
    let manifest = std::fs::read_to_string(root().join("contract/FROZEN.sha256"))
        .expect("read contract/FROZEN.sha256");
    let pinned: Vec<(String, String)> = manifest
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (sum, path) = l
                .split_once("  ")
                .unwrap_or_else(|| panic!("not a sha256sum line: {l:?}"));
            (path.to_owned(), sum.to_owned())
        })
        .collect();
    let actual = contract_files();
    let expected: String = actual
        .iter()
        .map(|(path, sum)| format!("{sum}  {path}\n"))
        .collect();
    assert_eq!(
        pinned, actual,
        "contract/v2 differs from contract/FROZEN.sha256. This is a new contract version; \
         the manifest for the current files is:\n{expected}"
    );
}

#[test]
fn contract_version_notes() {
    let text = contract();
    assert!(text.starts_with("# niobiumm contract v2\n\nStatus: Contract 2.12."));
    let section = |title: &str| -> String {
        let (_, from) = text
            .split_once(&format!("## {title}\n"))
            .unwrap_or_else(|| panic!("a '{title}' section"));
        from.split("\n## ").next().expect("a section").to_owned()
    };
    let s21 = section("Changes in 2.1");
    for part in ["§4.3", "§5.1", "§7.1"] {
        assert!(s21.contains(part), "Changes in 2.1 names {part}");
    }
    let s22 = section("Changes in 2.2");
    assert!(s22.contains("no semantic change"), "2.2 is rename-only");
    for part in ["§2.5", "nbm_enrolment_endpoint", "__Host-nbm-", "/niobiumm"] {
        assert!(s22.contains(part), "Changes in 2.2 names {part}");
    }
    let s24 = section("Changes in 2.4");
    for part in ["§9.1", "taken_seq", "expected_instance_head"] {
        assert!(s24.contains(part), "Changes in 2.4 names {part}");
    }
    let s23 = section("Changes in 2.3");
    for part in ["§7.1", "vector 9", "text rule"] {
        assert!(s23.contains(part), "Changes in 2.3 names {part}");
    }
    let s24 = section("Changes in 2.4");
    for part in ["§4.3", "§5.1", "§7.1"] {
        assert!(s24.contains(part), "Changes in 2.4 names {part}");
    }
    let s25 = section("Changes in 2.5");
    assert!(
        s25.contains("store_unsettled"),
        "Changes in 2.5 names store_unsettled"
    );
    let s26 = section("Changes in 2.6");
    for part in [
        "families_revoked",
        "held_user_reinvited",
        "least recently used",
        "generation",
        "the 30 seconds after a rotation",
        "one refresh at a time per session",
        "§2.3",
        "§9.2 step 3",
        "sqlite-journal",
        "start_up_failed",
        "realm_start_up_failed",
        "details.content",
        "store_unreadable",
        "snapshot_changed",
        "set-aside",
        "realm.retry_start_up",
        "stopping <step> <realm_id> <ends>",
        "carry <step> <realm_id>",
        "retry <step> <realm_id>",
    ] {
        assert!(s26.contains(part), "Changes in 2.6 names {part}");
    }
    let s27 = section("Changes in 2.7");
    for part in [
        "NBM_ADMIN_RUN_DIR",
        "rate_table_capped",
        "admin_answers_full",
        "SEEK_DATA",
        "intent.retiring",
        "realm_start_up_failed",
        "retry window",
        "formats are unchanged",
        "store_settling",
        "realm_id",
    ] {
        assert!(s27.contains(part), "Changes in 2.7 names {part}");
    }
    let s28 = section("Changes in 2.8");
    for part in [
        "store_too_large",
        "store_near_export_limit",
        "export_too_slow",
        "store_export_slow",
        "/run/niobiumm/admin/ends",
        "realm_answers_full",
        "page 2",
    ] {
        assert!(s28.contains(part), "Changes in 2.8 names {part}");
    }
    let s29 = section("Changes in 2.9");
    for part in [
        "dropped tally",
        "never dropped",
        "8 of its 32 places",
        "50 ms",
        "/args/accept_journal_gap",
        "member rows",
        "sqlite-wal",
        "instance.jsonl",
    ] {
        assert!(s29.contains(part), "Changes in 2.9 names {part}");
    }
    let s210 = section("Changes in 2.10");
    for part in [
        "sqlite-shm",
        "64 MiB",
        "never removing it",
        "26 seconds",
        "store_waiting",
        "fs.protected_regular=2",
        "chown",
        "correcting the 2.7 bullet",
    ] {
        assert!(s210.contains(part), "Changes in 2.10 names {part}");
    }
    let s211 = section("Changes in 2.11");
    for part in [
        "116 waiting",
        "88 waiting",
        "trusted-proxy setting",
        "briefly busy",
    ] {
        assert!(s211.contains(part), "Changes in 2.11 names {part}");
    }
    let s212 = section("Changes in 2.12");
    for part in [
        "intent_unreadable",
        "removal_pending",
        "admin_record_unreadable",
        "offline and not tombstoned",
        "16 MiB free",
    ] {
        assert!(s212.contains(part), "Changes in 2.12 names {part}");
    }
    assert!(text.contains("Contract 2.1: an additive erratum to contract 2"));
    assert!(
        text.contains("`health.contract` stay `2`"),
        "the label and health.contract stay 2"
    );
}

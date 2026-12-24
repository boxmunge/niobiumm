#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The seccomp profiles are measured from the suites in this directory, which spawn the real
//! binary. An admin op that no suite drives through the binary would leave its
//! syscalls out of the measurement, and operators would meet `os error 1` in production.
//! This guard makes every contract §6 op succeed through the binary somewhere here: some
//! suite calls `.admin("<op>", …)`, the success-asserting helper. A refusal
//! (`.admin_refused`) does not count.
//!
//! It is a name-level guard only: it can't tell which states an op was driven through. A
//! path reached only in some states (a tombstone of a realm that holds images, say) needs
//! its own binary-driven step.
use std::path::{Path, PathBuf};

/// Contract v2 §6.5–§6.20, §6.22 and §6.23, with §6.13 naming two ops.
const CONTRACT_OPS: usize = 19;

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The ops named by `### 6.N \`op\`` headings; `a` / `b` headings name two ops.
fn contract_ops() -> Vec<String> {
    let path = manifest().join("../../contract/v2/CONTRACT.md");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut ops = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("### 6.") else {
            continue;
        };
        for part in rest.split(" / ") {
            let mut ticks = part.split('`');
            if let (Some(_), Some(op), Some(_)) = (ticks.next(), ticks.next(), ticks.next()) {
                ops.push(op.to_owned());
            }
        }
    }
    ops
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs")
            && path.file_name().is_some_and(|n| n != "ops_inventory.rs")
        {
            out.push(path);
        }
    }
}

#[test]
fn binary_suites_drive_every_admin_op() {
    let ops = contract_ops();
    println!("parsed {} contract ops", ops.len());
    assert_eq!(
        ops.len(),
        CONTRACT_OPS,
        "the §6 heading parser found {ops:?}"
    );
    let mut files = Vec::new();
    rust_files(&manifest().join("tests"), &mut files);
    let sources: Vec<(PathBuf, String)> = files
        .into_iter()
        .map(|p| {
            let s = std::fs::read_to_string(&p).expect("read test source");
            (p, s)
        })
        .collect();
    let undriven: Vec<&String> = ops
        .iter()
        .filter(|op| !sources.iter().any(|(_, s)| drives_success(s, op)))
        .collect();
    assert!(
        undriven.is_empty(),
        "ops whose success path no suite in crates/niobiumm/tests drives through the binary \
         (`.admin(\"<op>\", …)`): {undriven:?}. Drive each in an e2e test, or the seccomp \
         measurement misses its syscalls"
    );
}

/// Whether `src` calls `.admin(` with `op` as the literal first argument.
fn drives_success(src: &str, op: &str) -> bool {
    let quoted = format!("\"{op}\"");
    src.split(".admin(")
        .skip(1)
        .any(|rest| rest.trim_start().starts_with(&quoted))
}

#[test]
fn drives_success_ignores_refusals() {
    assert!(drives_success(
        "h.admin(\n    \"health\",\n json!({}))",
        "health"
    ));
    assert!(!drives_success("h.admin_refused(\"health\", x)", "health"));
    assert!(!drives_success("h.admin(op, x); // \"health\"", "health"));
}

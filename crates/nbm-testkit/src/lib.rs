//! Dev-only helpers shared by integration tests. Never a normal dependency.
//!
//! Panics are how a test helper reports a failed assertion, so the workspace's panic lints
//! are relaxed here.
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

mod cbor;
pub mod harness;
pub mod http;
pub mod journal;
pub mod logscan;
pub mod passkey;
pub mod seed;
pub mod snapshot;
pub mod view;
pub mod wal;

pub use harness::{Harness, Role};

/// A plain connection to a store in place for a test to read or write it, which, like every
/// connection the roles open, never checkpoints on close: SQLite's default close would remove
/// the store's `-wal` and `-shm`, and `front` opens a store only once admin has made them.
///
/// # Errors
/// As `rusqlite::Connection::open` and `set_db_config`.
pub fn raw_store(path: impl AsRef<Path>) -> rusqlite::Result<rusqlite::Connection> {
    let c = rusqlite::Connection::open(path)?;
    c.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    Ok(c)
}

use jsonschema::{Draft, Resource, Validator};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const ID_BASE: &str = "https://niobiumm.example/contract/v2/";

/// Which of an op's two schemas to check against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaKind {
    Args,
    Result,
}

impl SchemaKind {
    fn suffix(self) -> &'static str {
        match self {
            Self::Args => "args",
            Self::Result => "result",
        }
    }
}

/// The vendored contract schemas directory (contract 2).
#[must_use]
pub fn schema_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contract/v2/schemas")
}

/// Every `*.json` schema file except `index.json` (the command index) in contract 2, as
/// `(file name, value)` sorted by name.
#[must_use]
pub fn load_all() -> Vec<(String, Value)> {
    static ALL: OnceLock<Vec<(String, Value)>> = OnceLock::new();
    ALL.get_or_init(|| load_dir(&schema_dir())).clone()
}

/// As [`load_all`], for any directory of schemas.
fn load_dir(dir: &Path) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("schema dir readable") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let name = path
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        if name == "index.json" {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("schema readable");
        let value: Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name} is not valid JSON: {e}"));
        out.push((name, value));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Compiles `schema` as draft 2020-12 with every contract file registered under its `$id`,
/// so `$ref`s between files resolve.
/// # Errors
/// The schema's own compile error.
pub fn compile(schema: &Value) -> Result<Validator, String> {
    compile_among(&load_all(), schema)
}

/// As [`compile`], resolving `$ref`s among `files` (one contract directory's schemas).
/// # Errors
/// The schema's own compile error.
pub fn compile_among(files: &[(String, Value)], schema: &Value) -> Result<Validator, String> {
    let mut options = jsonschema::options().with_draft(Draft::Draft202012);
    for (name, value) in files {
        let id = value
            .get("$id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{name} has no $id"))
            .to_owned();
        let resource = Resource::from_contents(value.clone())
            .unwrap_or_else(|e| panic!("{name}: not a usable schema resource: {e}"));
        options = options.with_resource(id, resource);
    }
    options.build(schema).map_err(|e| e.to_string())
}

fn schema_named(file: &str) -> Value {
    load_all()
        .into_iter()
        .find(|(n, _)| n == file)
        .unwrap_or_else(|| panic!("no schema {file} in {}", schema_dir().display()))
        .1
}

fn assert_valid(file: &str, value: &Value) {
    let validator = compile(&schema_named(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|e| format!("{} at {}", e, e.instance_path))
        .collect();
    assert!(
        errors.is_empty(),
        "{file} rejects {value}:\n  {}",
        errors.join("\n  ")
    );
}

/// Asserts that `value` matches the contract schema for `op` (`<op>.args.json` or
/// `<op>.result.json`).
pub fn assert_schema(op: &str, kind: SchemaKind, value: &Value) {
    assert_valid(&format!("{op}.{}.json", kind.suffix()), value);
}

/// The validation errors of `value` against `op`'s args schema (empty when it is valid).
#[must_use]
pub fn args_errors(op: &str, value: &Value) -> Vec<String> {
    let file = format!("{op}.args.json");
    let validator = compile(&schema_named(&file)).unwrap_or_else(|e| panic!("{file}: {e}"));
    validator
        .iter_errors(value)
        .map(|e| format!("{} at {}", e, e.instance_path))
        .collect()
}

/// Asserts that `value` matches the contract args schema for `op`.
pub fn assert_args(op: &str, value: &Value) {
    assert_valid(&format!("{op}.args.json"), value);
}

/// Asserts that `value` is a refusal envelope: `ok: false` and a valid `error`.
pub fn assert_error_envelope(value: &Value) {
    assert_eq!(
        value.get("ok"),
        Some(&Value::Bool(false)),
        "not a refusal: {value}"
    );
    assert_valid("envelope.response.json", value);
}

/// Asserts that `value` is a success envelope whose `result` matches `op`'s result schema.
pub fn assert_success_envelope(op: &str, value: &Value) {
    assert_eq!(
        value.get("ok"),
        Some(&Value::Bool(true)),
        "not a success: {value}"
    );
    assert_valid("envelope.response.json", value);
    let result = value.get("result").expect("success envelope has a result");
    assert_schema(op, SchemaKind::Result, result);
}

/// The schema `$id` prefix, for tests that build their own references.
#[must_use]
pub fn id_base() -> &'static str {
    ID_BASE
}

//! Journal line conformance: the JSON Schemas (contract 9.5) plus an independent checker for
//! the rules a schema cannot express. Nothing here calls `nbm_journal::chain`, so a bug in
//! the journal's own chain code cannot hide itself.
use crate::{compile, load_all};
use jsonschema::Validator;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::OnceLock;

/// Which journal a line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalKind {
    Realm,
    Instance,
}

impl JournalKind {
    fn schema_file(self) -> &'static str {
        match self {
            Self::Realm => "journal.realm_line.json",
            Self::Instance => "journal.instance_line.json",
        }
    }
}

/// The compiled line validator for `kind`, built once per process.
fn validator(kind: JournalKind) -> &'static Validator {
    static REALM: OnceLock<Validator> = OnceLock::new();
    static INSTANCE: OnceLock<Validator> = OnceLock::new();
    let (cell, file) = match kind {
        JournalKind::Realm => (&REALM, kind.schema_file()),
        JournalKind::Instance => (&INSTANCE, kind.schema_file()),
    };
    cell.get_or_init(|| {
        let schema = load_all()
            .into_iter()
            .find(|(n, _)| n == file)
            .unwrap_or_else(|| panic!("no schema {file}"))
            .1;
        compile(&schema).unwrap_or_else(|e| panic!("{file}: {e}"))
    })
}

/// The schema errors of one line (empty when it conforms).
#[must_use]
pub fn line_errors(kind: JournalKind, line: &Value) -> Vec<String> {
    validator(kind)
        .iter_errors(line)
        .map(|e| format!("{} at {}", e, e.instance_path))
        .collect()
}

/// Asserts that one line's bytes (with or without the trailing `\n`) match the line schema.
pub fn assert_line_valid(kind: JournalKind, line: &[u8]) {
    let value: Value = serde_json::from_slice(line.strip_suffix(b"\n").unwrap_or(line))
        .unwrap_or_else(|e| panic!("journal line is not JSON: {e}"));
    let errors = line_errors(kind, &value);
    assert!(
        errors.is_empty(),
        "journal line rejected by the schema: {value}\n  {}",
        errors.join("\n  ")
    );
}

/// Canonical JSON: keys sorted by UTF-8 bytes, no whitespace.
fn canon(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(serde_json::to_vec(k).expect("string"));
                out.push(b':');
                canon(&m[k], out);
            }
            out.push(b'}');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canon(x, out);
            }
            out.push(b']');
        }
        scalar => out.extend(serde_json::to_vec(scalar).expect("scalar")),
    }
}

fn unhex(s: &str) -> [u8; 32] {
    assert!(s.len() == 64, "digest {s:?} is not 64 hex characters");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digest");
    }
    out
}

fn str_at<'a>(line: &'a Value, key: &str) -> &'a str {
    line[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is not a string"))
}

/// Checks every line of the journal at `path` against its schema and the prose rules
/// (contract 9.5). Returns the last `seq`, or the first problem found.
/// # Errors
/// A description of the first violation, with its line number.
pub fn check_file(path: &Path, kind: JournalKind) -> Result<u64, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err("the file is empty; a journal always has a first line".into());
    }
    if bytes.last() != Some(&b'\n') {
        return Err("the file does not end in a newline".into());
    }
    // (seq, hash bytes) of the previous line, and the file's realm.
    let mut prev: Option<(u64, [u8; 32])> = None;
    let mut realm: Option<String> = None;
    let body = &bytes[..bytes.len() - 1];
    for (i, raw) in body.split(|b| *b == b'\n').enumerate() {
        let n = i + 1;
        if raw.is_empty() {
            return Err(format!("line {n}: blank line"));
        }
        let err = |m: &str| Err(format!("line {n}: {m}"));
        let line: Value = serde_json::from_slice(raw).map_err(|e| format!("line {n}: {e}"))?;
        let schema_errors = line_errors(kind, &line);
        if !schema_errors.is_empty() {
            return err(&format!("schema: {}", schema_errors.join("; ")));
        }
        let mut c = Vec::new();
        canon(&line, &mut c);
        if c != raw {
            return err("not canonically serialised");
        }
        let mut unhashed = line.clone();
        unhashed.as_object_mut().expect("object").remove("hash");
        let prev_bytes = unhex(str_at(&line, "prev"));
        let mut h = Sha256::new();
        h.update(prev_bytes);
        let mut body = Vec::new();
        canon(&unhashed, &mut body);
        h.update(&body);
        let digest: [u8; 32] = h.finalize().into();
        if digest != unhex(str_at(&line, "hash")) {
            return err("hash is not sha256(prev || canonical line without hash)");
        }
        let seq = line["seq"].as_u64().expect("seq");
        match prev {
            Some((p_seq, p_hash)) => {
                if seq != p_seq + 1 {
                    return err(&format!("seq is {seq}, expected {}", p_seq + 1));
                }
                if prev_bytes != p_hash {
                    return err("prev is not the previous line's hash");
                }
            }
            None => {
                let (want_seq, want_prev) = first_line_anchor(kind, &line)?;
                if seq != want_seq || prev_bytes != want_prev {
                    return err(&format!(
                        "the first line must have seq {want_seq} and the matching prev"
                    ));
                }
            }
        }
        let rid = str_at(&line, "realm_id");
        if realm.get_or_insert_with(|| rid.to_owned()) != rid && kind == JournalKind::Realm {
            return err("realm_id differs from the first line's");
        }
        if kind == JournalKind::Instance && line["subject"]["realm_id"] != line["realm_id"] {
            return err("realm_id differs from the subject's realm_id");
        }
        prev = Some((seq, digest));
    }
    Ok(prev.map_or(0, |(s, _)| s))
}

/// The `seq` and `prev` a journal's first line must have.
fn first_line_anchor(kind: JournalKind, line: &Value) -> Result<(u64, [u8; 32]), String> {
    let zero = (1, [0u8; 32]);
    match (kind, str_at(line, "event")) {
        (JournalKind::Instance, _) | (JournalKind::Realm, "realm.created") => Ok(zero),
        (JournalKind::Realm, "journal.started") => {
            let s = &line["subject"];
            Ok(
                match (
                    s["superseded_last_seq"].as_u64(),
                    s["superseded_last_hash"].as_str(),
                ) {
                    (Some(seq), Some(hash)) => (seq + 1, unhex(hash)),
                    _ => zero,
                },
            )
        }
        _ => Err("line 1: a realm journal starts with realm.created or journal.started".into()),
    }
}

/// Asserts that the journal file at `path` conforms (schema and prose rules). Returns the last
/// `seq`.
pub fn assert_file_valid(path: &Path, kind: JournalKind) -> u64 {
    check_file(path, kind).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

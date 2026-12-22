//! `witness/<realm_id>.intent`: `admin`'s record of an operation in progress (spec §10).
//! `front` can read it, so it never holds a secret: secret hashes only, plus finalise's new
//! `data_generation`, which `front` can already read in `.gen`.
use crate::chain::{ChainState, Kind};
use crate::error::JournalError;
use crate::line::JournalLine;
use crate::witness::{head_from_value, head_to_value, witness_intent_path, WITNESS_MODE};
use nbm_store::Head;
use nbm_types::fsutil::atomic_write;
use nbm_types::{canonical_json, RealmId};
use serde_json::{json, Value};
use std::io;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentRecord {
    /// The op name, or `flush` for a plain journal commit.
    pub op: String,
    /// The op's arguments with anything secret removed.
    pub args_redacted: Value,
    /// The target configuration (secret hashes only), for configuration ops.
    pub target_config: Option<Value>,
    /// The journal head before this op's lines.
    pub head_before: Head,
    /// The exact lines to append, contiguous from `head_before`.
    pub lines: Vec<JournalLine>,
    /// The consumed outbox rows.
    pub staging_ids: Vec<i64>,
    /// The last completed step.
    pub step: String,
    /// Kids the signer generated for this op.
    pub kids: Vec<String>,
    /// Store rows the op creates that recovery can't re-derive from its lines. Secret hashes
    /// at most, never a secret; finalise's state (counts, kids, the new `data_generation`)
    /// is also here, and `front` can read all of it.
    pub rows: Option<Value>,
}

const FIELDS: [&str; 9] = [
    "op",
    "args_redacted",
    "target_config",
    "head_before",
    "lines",
    "staging_ids",
    "step",
    "kids",
    "rows",
];

impl IntentRecord {
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "op": self.op,
            "args_redacted": self.args_redacted,
            "target_config": self.target_config,
            "head_before": head_to_value(self.head_before),
            "lines": self.lines.iter().map(JournalLine::to_value).collect::<Vec<_>>(),
            "staging_ids": self.staging_ids,
            "step": self.step,
            "kids": self.kids,
            "rows": self.rows,
        })
    }

    fn from_value(v: &Value) -> Result<Self, String> {
        let m = v.as_object().ok_or("not an object")?;
        if m.len() != FIELDS.len() || !FIELDS.iter().all(|f| m.contains_key(*f)) {
            return Err(format!("must hold exactly {}", FIELDS.join(", ")));
        }
        let get = |k: &str| m.get(k).ok_or(format!("{k} is missing"));
        let string = |k: &str| {
            get(k)?
                .as_str()
                .map(str::to_owned)
                .ok_or(format!("{k} is not a string"))
        };
        let parse = |k: &str| -> Result<Value, String> { get(k).cloned() };
        let object_or_null = |k: &str| match get(k)? {
            Value::Null => Ok(None),
            v @ Value::Object(_) => Ok(Some(v.clone())),
            _ => Err(format!("{k} is not an object or null")),
        };
        let rec = IntentRecord {
            op: string("op")?,
            args_redacted: parse("args_redacted")?,
            target_config: object_or_null("target_config")?,
            head_before: head_from_value(get("head_before")?).ok_or("head_before is malformed")?,
            lines: serde_json::from_value(parse("lines")?).map_err(|e| format!("lines: {e}"))?,
            staging_ids: serde_json::from_value(parse("staging_ids")?)
                .map_err(|e| format!("staging_ids: {e}"))?,
            step: string("step")?,
            kids: serde_json::from_value(parse("kids")?).map_err(|e| format!("kids: {e}"))?,
            rows: object_or_null("rows")?,
        };
        rec.check_lines()?;
        Ok(rec)
    }

    /// The recorded lines must chain on from `head_before`, all in one realm.
    fn check_lines(&self) -> Result<(), String> {
        let mut state = ChainState::new(Kind::Realm);
        state.head = self.head_before;
        self.lines.iter().try_for_each(|line| state.accept(line))
    }
}

/// Writes the intent record atomically.
///
/// # Errors
/// Any I/O error.
pub fn write_intent(witness_dir: &Path, realm_id: &RealmId, rec: &IntentRecord) -> io::Result<()> {
    atomic_write(
        &witness_intent_path(witness_dir, realm_id),
        &canonical_json(&rec.to_value()),
        WITNESS_MODE,
    )
}

/// Reads the intent record; `None` when there is none.
///
/// # Errors
/// `Io`, or `BadRecord` when it doesn't parse exactly or its lines don't chain.
pub fn read_intent(
    witness_dir: &Path,
    realm_id: &RealmId,
) -> Result<Option<IntentRecord>, JournalError> {
    let path = witness_intent_path(witness_dir, realm_id);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(JournalError::io(&path, e)),
    };
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| JournalError::bad_record(&path, e.to_string()))?;
    let rec = IntentRecord::from_value(&v).map_err(|r| JournalError::bad_record(&path, r))?;
    if rec.lines.iter().any(|l| l.realm_id != *realm_id) {
        return Err(JournalError::bad_record(&path, "lines name another realm"));
    }
    Ok(Some(rec))
}

/// Removes the intent record and fsyncs the directory. Fails if there is none.
///
/// # Errors
/// Any I/O error, including `NotFound`.
pub fn remove_intent(witness_dir: &Path, realm_id: &RealmId) -> io::Result<()> {
    std::fs::remove_file(witness_intent_path(witness_dir, realm_id))?;
    std::fs::File::open(witness_dir)?.sync_all()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rid() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
    }

    fn record(rows: Option<Value>) -> IntentRecord {
        IntentRecord {
            op: "member.reinvite".into(),
            args_redacted: json!({"user_id": "01jf0000000000000000000001"}),
            target_config: None,
            head_before: Head {
                seq: 2,
                hash: [3; 32],
            },
            lines: Vec::new(),
            staging_ids: Vec::new(),
            step: "open".into(),
            kids: Vec::new(),
            rows,
        }
    }

    #[test]
    fn intent_rows_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        for rows in [
            Some(json!({"invite": {"invite_id": "inv_01jf0000000000000000000002"}})),
            None,
        ] {
            let rec = record(rows);
            write_intent(dir.path(), &rid(), &rec).unwrap();
            assert_eq!(read_intent(dir.path(), &rid()).unwrap(), Some(rec));
        }
    }

    #[test]
    fn front_reads_the_op_of_a_written_intent() {
        let dir = tempfile::tempdir().unwrap();
        let rec = record(None);
        write_intent(dir.path(), &rid(), &rec).unwrap();
        let op = nbm_store::witness::intent_op(dir.path(), &rid()).unwrap();
        assert_eq!(op.as_deref(), Some("member.reinvite"));
        let flush = IntentRecord {
            op: nbm_store::witness::FLUSH_INTENT_OP.into(),
            ..rec
        };
        write_intent(dir.path(), &rid(), &flush).unwrap();
        let op = nbm_store::witness::intent_op(dir.path(), &rid()).unwrap();
        assert_eq!(op.as_deref(), Some(nbm_store::witness::FLUSH_INTENT_OP));
    }

    #[test]
    fn intent_without_rows_field_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = record(None).to_value();
        v.as_object_mut().unwrap().remove("rows");
        std::fs::write(witness_intent_path(dir.path(), &rid()), canonical_json(&v)).unwrap();
        let err = read_intent(dir.path(), &rid()).unwrap_err();
        assert!(err.to_string().contains("must hold exactly"), "{err}");
    }

    #[test]
    fn intent_rows_must_be_object_or_null() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = record(None).to_value();
        v.as_object_mut().unwrap().insert("rows".into(), json!([1]));
        std::fs::write(witness_intent_path(dir.path(), &rid()), canonical_json(&v)).unwrap();
        assert!(read_intent(dir.path(), &rid()).is_err());
    }
}

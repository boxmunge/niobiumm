//! The line parser and hash rule as they were before the typed fast path (f3f612c): the
//! oracle the fast path is tested and fuzzed against. Built only on `canonical_json` and
//! `chain_hash`, never on `write_canonical`, so it stays independent of what it checks.
use super::{chain_hash, unhex, JournalLine, LineError, JV};
use nbm_types::canonical_json;
use serde_json::Value;

/// The reference `parse_line`: the line and `chain_hash(prev, line without hash)`.
pub(crate) fn parse_line_reference(bytes: &[u8]) -> Result<(JournalLine, [u8; 32]), LineError> {
    let mut v: Value = serde_json::from_slice(bytes).map_err(|e| LineError::Bad(e.to_string()))?;
    match v.get("jv").and_then(Value::as_u64) {
        Some(jv) if jv == u64::from(JV) => {}
        Some(jv) if jv > u64::from(JV) => return Err(LineError::TooNew(jv)),
        _ => {
            return Err(LineError::Bad(
                "jv is missing or not a known version".into(),
            ))
        }
    }
    if canonical_json(&v) != bytes {
        return Err(LineError::Bad(
            "the line is not canonically serialised".into(),
        ));
    }
    let line: JournalLine =
        serde_json::from_value(v.clone()).map_err(|e| LineError::Bad(e.to_string()))?;
    if let Value::Object(m) = &mut v {
        m.remove("hash");
    }
    let hash = chain_hash(&unhex(&line.prev), &v);
    Ok((line, hash))
}

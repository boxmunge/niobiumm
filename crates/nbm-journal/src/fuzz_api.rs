//! Fuzz-only entry points, compiled only under `cfg(fuzzing)` (set by cargo-fuzz): thin
//! wrappers that call private parsers, with no logic of their own.
use crate::line::{self, reference, JournalLine, LineError};

/// A parsed line and the hash its `hash` field must equal.
pub type Parsed = Result<(JournalLine, [u8; 32]), String>;

fn text(e: LineError) -> String {
    match e {
        LineError::TooNew(jv) => format!("too new: {jv}"),
        LineError::Bad(r) => r,
    }
}

/// Wraps `line::parse_line`; `TooNew(jv)` reads `too new: <jv>`, `Bad(r)` reads `r`.
///
/// # Errors
/// As `line::parse_line`.
pub fn parse_line(bytes: &[u8]) -> Parsed {
    line::parse_line(bytes).map_err(text)
}

/// Wraps the reference parser the fast `parse_line` replaced (the differential oracle).
///
/// # Errors
/// As `parse_line`.
pub fn parse_line_reference(bytes: &[u8]) -> Parsed {
    reference::parse_line_reference(bytes).map_err(text)
}

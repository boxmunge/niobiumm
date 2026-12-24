//! Error and warning types (contract §6.3, §6.5).
use serde::{Deserialize, Serialize};
use std::fmt;

/// Contract §6.3 error codes, serialised in snake_case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadJson,
    RequestTooLarge,
    UnsupportedVersion,
    UnknownOp,
    UnknownField,
    MissingField,
    InvalidValue,
    RealmNotFound,
    RealmTombstoned,
    RealmNotReady,
    RevisionConflict,
    CapExceeded,
    Conflict,
    Internal,
    /// Admin is serving while it finishes its start-up work on the stores: retry later.
    AdminStarting,
    /// `restore.finalise`: the put-back store doesn't hold the rows its `export.snapshot`
    /// recorded; put the snapshot back as exported.
    SnapshotChanged,
    /// `export.snapshot`: the copy did not finish within its deadline; retry a few times
    /// before telling the owner.
    StoreSettling,
    /// `export.snapshot`: the store is larger than a store is copied up to; retrying does not
    /// help.
    StoreTooLarge,
    /// `export.snapshot`: the copy, or the steps after it, did not finish within the op's
    /// deadline at the rate the disk reached; retrying in the same run does not help.
    ExportTooSlow,
}

impl ErrorCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadJson => "bad_json",
            Self::RequestTooLarge => "request_too_large",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnknownOp => "unknown_op",
            Self::UnknownField => "unknown_field",
            Self::MissingField => "missing_field",
            Self::InvalidValue => "invalid_value",
            Self::RealmNotFound => "realm_not_found",
            Self::RealmTombstoned => "realm_tombstoned",
            Self::RealmNotReady => "realm_not_ready",
            Self::RevisionConflict => "revision_conflict",
            Self::CapExceeded => "cap_exceeded",
            Self::Conflict => "conflict",
            Self::Internal => "internal",
            Self::AdminStarting => "admin_starting",
            Self::SnapshotChanged => "snapshot_changed",
            Self::StoreSettling => "store_settling",
            Self::StoreTooLarge => "store_too_large",
            Self::ExportTooSlow => "export_too_slow",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error that carries everything the operator needs. `field` is an RFC 6901
/// JSON Pointer into the request, or `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NbmError {
    pub code: ErrorCode,
    pub field: Option<String>,
    pub message: String,
    pub fix: String,
}

impl NbmError {
    /// An internal error for a failed `what` on `path`.
    #[must_use]
    pub fn io(what: &str, path: &std::path::Path, e: &std::io::Error, fix: &'static str) -> Self {
        Self::new(
            ErrorCode::Internal,
            None,
            format!("{what} {}: {e}", path.display()),
            fix,
        )
    }

    #[must_use]
    pub fn new(
        code: ErrorCode,
        field: Option<String>,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            code,
            field,
            message: message.into(),
            fix: fix.into(),
        }
    }

    /// An `internal` error with no field.
    #[must_use]
    pub fn internal(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, None, message, fix)
    }

    /// A `conflict` error with no field; add one with [`NbmError::at`].
    #[must_use]
    pub fn conflict(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, None, message, fix)
    }

    /// An `invalid_value` error with no field; add one with [`NbmError::at`].
    #[must_use]
    pub fn invalid(message: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidValue, None, message, fix)
    }

    /// Sets the JSON Pointer this error points at.
    #[must_use]
    pub fn at(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }
}

impl fmt::Display for NbmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(field) = &self.field {
            write!(f, " at {field}")?;
        }
        write!(f, ": {} (fix: {})", self.message, self.fix)
    }
}

impl std::error::Error for NbmError {}

/// Appends `key` to the JSON Pointer `base` as one RFC 6901 reference token
/// (`~` becomes `~0`, `/` becomes `~1`).
#[must_use]
pub fn pointer_push(base: &str, key: &str) -> String {
    format!("{base}/{}", key.replace('~', "~0").replace('/', "~1"))
}

/// The only warning code in contract v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    LowContrast,
}

/// Something worth telling the operator that doesn't stop the apply (§6.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    pub code: WarningCode,
    pub field: String,
    pub message: String,
    pub fix: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_serialise_snake_case() {
        assert_eq!(
            serde_json::to_string(&ErrorCode::RevisionConflict).unwrap(),
            "\"revision_conflict\""
        );
        assert_eq!(ErrorCode::CapExceeded.to_string(), "cap_exceeded");
    }

    #[test]
    fn error_serialises_null_field_and_refuses_unknown() {
        let e = NbmError::new(ErrorCode::Conflict, None, "m", "f");
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"code":"conflict","field":null,"message":"m","fix":"f"}"#
        );
        assert!(serde_json::from_str::<NbmError>(
            r#"{"code":"conflict","field":null,"message":"m","fix":"f","x":1}"#
        )
        .is_err());
    }

    #[test]
    fn pointer_push_escapes() {
        assert_eq!(pointer_push("/a", "b~c/d"), "/a/b~0c~1d");
        assert_eq!(pointer_push("", "x"), "/x");
    }

    #[test]
    fn warning_serialises() {
        let w = Warning {
            code: WarningCode::LowContrast,
            field: "/a".into(),
            message: "m".into(),
            fix: "f".into(),
        };
        assert!(serde_json::to_string(&w)
            .unwrap()
            .contains("\"low_contrast\""));
    }
}

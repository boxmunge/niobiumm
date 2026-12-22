//! Fuzz-only entry points, compiled only under `cfg(fuzzing)` (set by cargo-fuzz): thin
//! wrappers that call private parsers, with no logic of their own.
use std::collections::{BTreeMap, BTreeSet};

use nbm_store::RealmConfig;
use nbm_types::NbmError;
use serde_json::Value;

use crate::envelope::parse_args;
use crate::ops::apply::{validate_apply, ApplyArgs};
use crate::ops::finalise;

/// Wraps `parse_args::<ApplyArgs>` then `ops::apply::validate_apply`, with no other realms
/// and no stored images.
///
/// # Errors
/// As `parse_args` and `validate_apply`.
pub fn realm_apply_validate(args: &Value, current: Option<&RealmConfig>) -> Result<(), NbmError> {
    let a: ApplyArgs = parse_args(args)?;
    validate_apply(&a, current, &BTreeMap::new(), &BTreeSet::new()).map(|_| ())
}

/// Wraps `parse_args::<ops::finalise::Args>` (the `restore.finalise` argument shape).
///
/// # Errors
/// As `parse_args`.
pub fn finalise_args(args: &Value) -> Result<(), NbmError> {
    parse_args::<finalise::Args>(args).map(|_| ())
}

//! `witness/<realm_id>.head` and `.gen` (contract §2.3). The formats and their readers and
//! writers live in `nbm-store` so `front` can read them; this module maps their errors.
use crate::error::JournalError;
use nbm_store::witness::{self, WitnessError};
use nbm_store::Head;
use nbm_types::RealmId;
use std::path::Path;

pub use nbm_store::witness::{
    head_from_value, head_to_value, witness_gen_path, witness_head_path, witness_intent_path,
    write_gen, write_head, WITNESS_MODE,
};

fn map_err(e: WitnessError) -> JournalError {
    match e {
        WitnessError::Io { path, source } => JournalError::io(&path, source),
        WitnessError::Bad { path, why } => JournalError::bad_record(&path, why),
    }
}

/// Reads the witness head; `None` when the file doesn't exist.
///
/// # Errors
/// `Io`, or `BadRecord` when the file isn't exactly a canonical head.
pub fn read_head(witness_dir: &Path, realm_id: &RealmId) -> Result<Option<Head>, JournalError> {
    witness::read_head(witness_dir, realm_id).map_err(map_err)
}

/// Reads `<realm_id>.gen`; `None` when the file doesn't exist.
///
/// # Errors
/// `Io`, or `BadRecord` when the file isn't exactly 64 lowercase hex characters.
pub fn read_gen(witness_dir: &Path, realm_id: &RealmId) -> Result<Option<[u8; 32]>, JournalError> {
    witness::read_gen(witness_dir, realm_id).map_err(map_err)
}

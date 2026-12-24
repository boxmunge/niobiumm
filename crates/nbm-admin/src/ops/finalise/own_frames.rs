//! Finalise's own `-wal` frames on a resume. Steps 5–7 write the put-back store, whose main
//! file never carries the witness generation before the seal, so frames they leave in its
//! `-wal` (admin stopped before its checkpoint, or another connection kept the `-wal` from
//! being emptied) would read as another store's. On a resume up to `replayed` the `-wal` is
//! read from a private folded copy: when the state it holds is the store this finalise
//! checked (its generation), the frames are this finalise's own and are checkpointed into the
//! store; anything else is left for check 2's store half, which refuses it.
use super::FinaliseState;
use crate::paths::Paths;
use crate::recover::Fail;
use nbm_store::witness::hex32;
use nbm_store::{open_store, OpenMode, StoreError};
use nbm_types::{ErrorCode, RealmId};

/// Folds this finalise's own frames into the store; a `-wal` that isn't its own is left
/// as it is.
///
/// # Errors
/// `Retry` when the `-wal` can't be read or the checkpoint is kept from finishing.
pub(super) fn take_own_frames(p: &Paths, id: &RealmId, st: &FinaliseState) -> Result<(), Fail> {
    match crate::wal_verdict::own_wal(p, id, true) {
        Ok(()) => return Ok(()),
        Err(StoreError::Tampered(_)) => {}
        Err(e) => return Err(Fail::Retry(e.into())),
    }
    let m = match crate::wal_fold::folded_meta(p, id) {
        Ok(m) => m,
        Err(e) if e.code == ErrorCode::Conflict => return Ok(()),
        Err(e) => return Err(Fail::Retry(e)),
    };
    if hex32(&m.data_generation) != st.store_generation {
        return Ok(());
    }
    open_store(&p.store(id), id, OpenMode::Admin)?.checkpoint_truncate()?;
    eprintln!("admin: restore.finalise of {id}: its own -wal frames were folded into the store");
    Ok(())
}

//! Finalise's own `-wal` frames on a resume. Steps 5–7 and the sealing commit write the
//! put-back store, whose main file never carries the witness generation before the seal's
//! checkpoint, so frames they leave in its `-wal` (admin stopped before its checkpoint, or
//! another connection kept the `-wal` from being emptied) would read as another store's. On
//! a resume up to `replayed`, and when a sealing commit is finished, the store is opened in
//! place only while its main file's `meta` row carries the generation this finalise checked,
//! or G′ once the seal's checkpoint was cut short (`wal_verdict::open_resuming_finalise`), and
//! its frames are checkpointed only when the
//! state they hold carries that generation or the one the seal writes (G′); anything else is
//! left as it is for the store check that follows, which refuses it. No copy of the store or
//! its `-wal` is made.
use super::FinaliseState;
use crate::paths::Paths;
use crate::recover::Fail;
use nbm_store::witness::hex32;
use nbm_store::{meta, StoreError};
use nbm_types::RealmId;

/// Checkpoints this finalise's own frames into the store; a `-wal` that isn't its own is
/// left as it is.
///
/// # Errors
/// `Retry` when the store can't be read or the checkpoint is kept from finishing.
pub(super) fn take_own_frames(p: &Paths, id: &RealmId, st: &FinaliseState) -> Result<(), Fail> {
    match crate::wal_verdict::own_wal(p, id, true) {
        Ok(()) => return Ok(()),
        Err(StoreError::Tampered(_)) => {}
        Err(e) => return Err(Fail::Retry(e.into())),
    }
    let generations = [st.store_generation.as_str(), st.generation.as_str()];
    let store = match crate::wal_verdict::open_resuming_finalise(p, id, generations) {
        Ok(Some(store)) => store,
        Ok(None) | Err(StoreError::Tampered(_)) => return Ok(()),
        Err(e) => return Err(Fail::Retry(e.into())),
    };
    let m = store.read_tx(meta::get)?;
    let held = hex32(&m.data_generation);
    if held != st.store_generation && held != st.generation {
        return Ok(());
    }
    store.checkpoint_truncate()?;
    eprintln!("admin: restore.finalise of {id}: its own -wal frames were folded into the store");
    Ok(())
}

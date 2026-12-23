//! Start-up store migration: admin is the only process that migrates (front refuses a store
//! below this binary's schema). Runs before recovery, so every later open sees the current
//! schema. A failed migration leaves the store at its old version, usable by the old binary
//! (contract §9.4). The realm reports `store_not_migrated` with a `migration_failed` warning,
//! the witness is untouched, and the next start retries.
use crate::ctx::Ctx;
use crate::paths::Paths;
use crate::state::restored;
use nbm_store::{meta, migrate, open_store, MigrateOutcome, OpenMode, Store, StoreError};
use nbm_types::{NbmError, RealmId};

/// Migrates every listed realm's store under the configuration lock and the realm's lock.
/// A store that does not open is left for the realm's own health report.
pub async fn migrate_all(ctx: &Ctx) {
    let ids: Vec<RealmId> = ctx.realms.all().0.keys().copied().collect();
    for id in ids {
        let _config = ctx.config_lock.lock().await;
        let _realm = ctx.locks.lock(&id).await;
        let paths = ctx.paths.clone();
        if let Err(e) = ctx.pool.run(move || migrate_one(&paths, &id)).await {
            eprintln!("admin: the store of {id} could not be migrated; the realm is not ready until it is: {e}");
        }
    }
}

fn migrate_one(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    // An unopenable store (missing, tampered, too new, a -wal it doesn't own) is reported by
    // the realm's state.
    if let Err(e) = crate::wal_fold::settle(paths, id) {
        eprintln!("admin: the store of {id} was not opened: {}", e.message);
        return Ok(());
    }
    let Ok(mut store) = open_store(&paths.store(id), id, OpenMode::Admin) else {
        return Ok(());
    };
    let m = store.read_tx(meta::get)?;
    if restored(paths, id, &m) {
        eprintln!("admin: the store of {id} is a restore; restore.finalise migrates it");
        return Ok(());
    }
    migrate_store(&mut store)
        .map(|_| ())
        .map_err(|e: StoreError| e.into())
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) fn migrate_store(store: &mut Store) -> Result<MigrateOutcome, StoreError> {
    migrate(store)
}

/// Test hook: `NBM_TEST_FAIL_MIGRATION` makes every migration step fail after it applied.
#[cfg(feature = "test-hooks")]
pub(crate) fn migrate_store(store: &mut Store) -> Result<MigrateOutcome, StoreError> {
    if std::env::var_os("NBM_TEST_FAIL_MIGRATION").is_none() {
        return migrate(store);
    }
    nbm_store::migrate_with(
        store,
        nbm_store::compiled_migrations(),
        nbm_store::STORE_SCHEMA,
        Some(|_| Err(StoreError::Migration("injected fault".into()))),
    )
}

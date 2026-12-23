//! Forward-only migrations. Each step is one transaction that also sets `user_version`
//! and `meta.store_schema`, so a failure leaves the store at its old schema (contract §9.4).
use crate::error::StoreError;
use crate::open::Store;
use crate::schema::{
    schema_hash, MIGRATION_V2, MIGRATION_V3, MIGRATION_V4, SCHEMA_V2_HASH, SCHEMA_V3_HASH,
    SCHEMA_V4_HASH, STORE_SCHEMA,
};
use rusqlite::Transaction;

pub struct Migration {
    /// The schema version this step produces. Steps are applied in order, each from `to - 1`.
    pub to: u32,
    pub name: &'static str,
    /// The `sqlite_master` hash the schema must have once this step has run.
    pub expected_hash: [u8; 32],
    pub apply: fn(&Transaction) -> Result<(), StoreError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrateOutcome {
    pub from: u32,
    pub to: u32,
}

/// Every migration this binary knows. Schema v1 is the baseline.
static MIGRATIONS: &[Migration] = &[
    Migration {
        to: 2,
        name: "app_enrolment",
        expected_hash: SCHEMA_V2_HASH,
        apply: v2,
    },
    Migration {
        to: 3,
        name: "ceremony_key_indexes",
        expected_hash: SCHEMA_V3_HASH,
        apply: v3,
    },
    Migration {
        to: 4,
        name: "credential_rows_not_reused",
        expected_hash: SCHEMA_V4_HASH,
        apply: v4,
    },
];

fn v2(tx: &Transaction) -> Result<(), StoreError> {
    tx.execute_batch(MIGRATION_V2)
        .map_err(|e| StoreError::sqlite(tx, e))
}

fn v3(tx: &Transaction) -> Result<(), StoreError> {
    tx.execute_batch(MIGRATION_V3)
        .map_err(|e| StoreError::sqlite(tx, e))
}

fn v4(tx: &Transaction) -> Result<(), StoreError> {
    tx.execute_batch(MIGRATION_V4)
        .map_err(|e| StoreError::sqlite(tx, e))
}

/// The migrations compiled into this binary, in order.
pub fn compiled_migrations() -> &'static [Migration] {
    MIGRATIONS
}

/// Called inside a step's transaction after `user_version` is set, before commit.
#[cfg(feature = "test-hooks")]
pub type Fault = fn(&Transaction) -> Result<(), StoreError>;
#[cfg(not(feature = "test-hooks"))]
type Fault = fn(&Transaction) -> Result<(), StoreError>;

/// Brings a store up to this binary's schema.
///
/// # Errors
/// Any failing step aborts its own transaction and is returned; earlier steps stay applied.
/// A gap in the migration list is an error, never a silent stop at an old version.
pub fn migrate(store: &mut Store) -> Result<MigrateOutcome, StoreError> {
    run(store, MIGRATIONS, STORE_SCHEMA, None)
}

/// Runs an arbitrary migration list towards `target`, with an optional fault point.
///
/// # Errors
/// As [`migrate`].
#[cfg(feature = "test-hooks")]
pub fn migrate_with(
    store: &mut Store,
    migrations: &[Migration],
    target: u32,
    fault: Option<Fault>,
) -> Result<MigrateOutcome, StoreError> {
    run(store, migrations, target, fault)
}

fn run(
    store: &mut Store,
    migrations: &[Migration],
    target: u32,
    fault: Option<Fault>,
) -> Result<MigrateOutcome, StoreError> {
    store
        .extra_hashes
        .extend(migrations.iter().map(|m| (m.to, m.expected_hash)));
    let from = store.write_tx(read_version)?;
    let mut at = from;
    for m in migrations.iter().filter(|m| m.to > from && m.to <= target) {
        if Some(m.to) != at.checked_add(1) {
            return Err(StoreError::Migration(format!(
                "migration `{}` produces v{} but the store is at v{at}",
                m.name, m.to
            )));
        }
        store.write_tx(|tx| {
            (m.apply)(tx)?;
            tx.pragma_update(None, "user_version", m.to)
                .map_err(|e| StoreError::sqlite(tx, e))?;
            let n = tx
                .execute("UPDATE meta SET store_schema = ?1", [m.to])
                .map_err(|e| StoreError::sqlite(tx, e))?;
            if n != 1 {
                return Err(StoreError::Tampered("meta row is missing".into()));
            }
            if schema_hash(tx)? != m.expected_hash {
                return Err(StoreError::Migration(format!(
                    "migration `{}` left a schema that differs from the compiled v{} hash",
                    m.name, m.to
                )));
            }
            fault.map_or(Ok(()), |f| f(tx))
        })?;
        at = m.to;
    }
    if at != target {
        return Err(StoreError::Migration(format!(
            "no migration path from v{at} to v{target}"
        )));
    }
    Ok(MigrateOutcome { from, to: at })
}

fn read_version(tx: &Transaction) -> Result<u32, StoreError> {
    let v: i64 = tx
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| StoreError::sqlite(tx, e))?;
    u32::try_from(v).map_err(|_| StoreError::Tampered("negative user_version".into()))
}

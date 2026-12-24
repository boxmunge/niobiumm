//! Realm and member storage: schema v1, the defensive open, atomic migrations and the outbox.
//!
//! Every byte of a store is untrusted input to `admin` (spec §2.2), so the open path
//! verifies the schema before anything is read from the tables.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

mod admin_conn;
#[cfg(test)]
mod admin_open_tests;
pub mod assets;
pub mod audit;
pub mod ceremonies;
pub mod codes;
pub mod config;
pub mod config_copy;
pub mod content;
pub mod credentials;
pub mod cut_checkpoint;
pub mod deny;
pub mod enrol;
pub mod enrolments;
mod error;
pub mod families;
pub mod gate;
mod heap;
mod hot_journal;
pub mod invite_token;
pub mod limits;
pub mod member_admin;
pub mod member_pages;
pub mod members;
pub mod meta;
mod meta_page;
mod migrate;
mod open;
mod open_conns;
pub mod outbox;
mod place;
mod pool;
pub mod purge;
pub mod refresh;
pub mod registry;
pub mod restore;
pub mod role_purge;
mod schema;
pub mod sessions;
pub mod snapshot;
pub mod stats;
pub mod to_wal;
pub mod wal_guard;
pub mod witness;

pub use admin_conn::{
    long_statements, stop_asked, stoppable, within, StopAsked, ADMIN_STATEMENT_LIMIT,
};
pub use config::{
    read_config, write_config, ClientEntry, ClientKind, EnrolmentCfg, GateRouteEntry, KeyEntry,
    KeyState, RealmConfig, RealmSettings, RoleEntry, RoleState,
};
pub use error::StoreError;
pub use heap::cap_heap;
pub use meta::{Head, Meta};
#[cfg(feature = "test-hooks")]
pub use migrate::migrate_with;
pub use migrate::{compiled_migrations, migrate, MigrateOutcome, Migration};
#[cfg(feature = "test-hooks")]
pub use open::create_store_at;
pub use open::{create_store, open_store, open_store_keeping_wal, OpenMode, Store};
pub use open_conns::{is_busy, read_outside_sqlite};
pub use pool::Pool;
pub use registry::{
    read_registry, write_registry, PendingRealm, Registry, RegistryEntry, RegistryState,
};
pub use schema::{
    schema_hash, SCHEMA_V1_HASH, SCHEMA_V2_HASH, SCHEMA_V3_HASH, SCHEMA_V4_HASH, STORE_SCHEMA,
};

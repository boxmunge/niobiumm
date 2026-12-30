//! Admin role: the admin socket and realm management.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

pub mod ctx;
pub mod envelope;
mod export_file;
pub mod export_watch;
pub mod fault;
pub mod flush;
pub mod flusher;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz_api;
pub(crate) mod invite_token;
mod keys;
pub mod locks;
mod migrate_stores;
mod new_store;
mod ops;
pub mod paths;
pub mod quota;
pub mod recover;
mod registry;
mod run_files;
mod secret;
pub mod server;
mod set_aside;
pub mod shared_dir;
pub mod shutdown_flush;
pub mod space;
mod start_ends;
mod start_note;
pub mod startup;
pub mod state;
mod stray_stores;
pub mod tick;
mod tick_keys;
mod timefmt;
pub mod to_wal;
mod unflushed;
pub mod wal_verdict;

use nbm_types::NbmError;
use std::path::PathBuf;
use std::time::Duration;

pub use ctx::Ctx;
pub use ops::dispatch;
pub use recover::{recover_all, recover_realm, Outcome, RecoveryReport};
pub use server::Server;
pub use state::RealmState;

/// Every crash point admin's own ops define, in the order they are reached (the journal
/// commit's points are in `nbm_journal::fault::COMMIT_POINTS`).
pub const FAULT_POINTS: &[&str] = &[
    "create.intent",
    "create.keys",
    "create.config",
    "create.store",
    "create.instance_journal",
    "create.realm_journal",
    "apply.config_written",
    "apply.committed",
    "apply.assets_collected",
    "prune.intent",
    "prune.config",
    "prune.commit",
    "client_rotate.intent",
    "client_rotate.config",
    "client_rotate.commit",
    "keys_rotate.intent",
    "keys_rotate.config",
    "keys_rotate.signer",
    "keys_rotate.commit",
    "tombstone.intent",
    "tombstone.cut_off",
    "tombstone.commit",
    "tombstone.config",
    "tombstone.signer",
    "member_disable.commit",
    "member_enable.commit",
    "member_reinvite.commit",
    "export_snapshot.copied",
    "finalise.intent",
    "finalise.migrated",
    "finalise.replayed",
    "finalise.keys_listed",
    "finalise.keys_made",
    "finalise.keys_set",
    "finalise.anchor_tmp",
    "finalise.anchor_aside",
    "finalise.anchor_swapped",
    "finalise.anchored",
    "finalise.sealing",
    "finalise.sealed",
    "finalise.gen_written",
    "admin.before_reply",
];

/// A connection with no complete request for this long is closed (contract §6.1).
pub const IDLE_CLOSE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct AdminConfig {
    pub root: PathBuf,
    /// The uid the signer socket must belong to (production: 64102).
    pub signer_uid: u32,
    pub idle: Duration,
    /// How often the maintenance tick runs (production: 600 s).
    pub tick: Duration,
    /// How often the flusher lists the marker directory (production: 2 s).
    pub flush_poll: Duration,
    /// How long start-up retries the signer socket (contract §2.2: 30 s).
    pub signer_window: Duration,
}

impl AdminConfig {
    #[must_use]
    pub fn new(root: PathBuf, signer_uid: u32) -> Self {
        Self {
            root,
            signer_uid,
            idle: IDLE_CLOSE,
            tick: tick::TICK_EVERY,
            flush_poll: flusher::POLL_EVERY,
            signer_window: Duration::from_secs(30),
        }
    }
}

/// Binds the admin socket and serves until `shutdown` resolves, then flushes once and
/// returns. A `shutdown` before the socket is bound (while admin waits for the signer or does
/// its start-up work on the stores) returns `Ok` at once.
///
/// # Errors
/// A refusal to start, a listener failure, or a failed final flush.
pub async fn run(
    cfg: AdminConfig,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), NbmError> {
    let mut shutdown = std::pin::pin!(shutdown);
    match Server::bind_unless(cfg, shutdown.as_mut()).await? {
        Some(server) => server.serve_until(shutdown).await,
        None => Ok(()),
    }
}

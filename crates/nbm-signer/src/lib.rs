//! Signer role: holds keys and signs tokens (spec §2.4).
//!
//! The only process with private signing keys. It answers a narrow JSON-lines
//! protocol on a Unix socket and identifies each caller by `SO_PEERCRED` uid.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

mod audit;
mod audit_counts;
mod audit_files;
mod audit_held;
mod claims;
mod keys;
mod limits;
mod refusal_log;
mod server;

use std::path::PathBuf;
use std::sync::Arc;

use nbm_types::{ErrorCode, NbmError, SystemClock};

pub use nbm_proto::SignerCode;
pub use server::Server;

/// A refusal carried to the wire as `{code, message}`.
#[derive(Debug)]
pub(crate) struct SignerError {
    pub code: SignerCode,
    pub message: String,
}

impl SignerError {
    pub fn new(code: SignerCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(SignerCode::Internal, message)
    }
}

/// Where the signer lives and who may call it.
#[derive(Debug, Clone)]
pub struct SignerConfig {
    pub root: PathBuf,
    pub front_uid: u32,
    pub admin_uid: u32,
    /// Group of the socket (production: [`SignerConfig::SHARED_GID`]).
    pub gid: u32,
}

impl SignerConfig {
    pub const SHARED_GID: u32 = 64100;

    #[must_use]
    pub fn new(root: PathBuf, front_uid: u32, admin_uid: u32) -> Self {
        Self {
            root,
            front_uid,
            admin_uid,
            gid: Self::SHARED_GID,
        }
    }

    /// Refuses `front_uid == admin_uid` unless built with `test-hooks`.
    ///
    /// # Errors
    /// `invalid_value` when the two roles share a uid.
    pub fn validate(&self) -> Result<(), NbmError> {
        self.validate_with(cfg!(feature = "test-hooks"))
    }

    #[doc(hidden)]
    pub fn validate_with(&self, allow_shared_uid: bool) -> Result<(), NbmError> {
        if self.front_uid == self.admin_uid && !allow_shared_uid {
            return Err(NbmError::new(
                ErrorCode::InvalidValue,
                Some("/front_uid".into()),
                format!(
                    "front and admin share uid {}; the signer could not tell their callers apart",
                    self.front_uid
                ),
                "run front and admin under different uids (64101 and 64103)",
            ));
        }
        Ok(())
    }
}

/// Binds the socket and serves until `shutdown` resolves, then finishes the requests in
/// flight and returns.
///
/// # Errors
/// A refusal to start (bad config, unreadable key store, bad socket path).
pub async fn run(
    cfg: SignerConfig,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), NbmError> {
    #[cfg(feature = "test-hooks")]
    let clock: Arc<dyn nbm_types::Clock + Send + Sync> =
        match std::env::var("NBM_TEST_CLOCK_OFFSET") {
            Ok(v) => Arc::new(nbm_types::OffsetClock::new(v.parse().map_err(|_| {
                NbmError::invalid(
                    "NBM_TEST_CLOCK_OFFSET is not an integer",
                    "set whole seconds",
                )
            })?)),
            Err(_) => Arc::new(SystemClock),
        };
    #[cfg(not(feature = "test-hooks"))]
    let clock: Arc<dyn nbm_types::Clock + Send + Sync> = Arc::new(SystemClock);
    Server::bind_with_clock(cfg, clock)?
        .serve_until(shutdown)
        .await;
    Ok(())
}

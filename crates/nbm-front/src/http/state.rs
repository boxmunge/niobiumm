//! Process-wide state every handler shares: paths, the MAC key, the clock, the logger, the
//! caches and the volume limiters.
use crate::cache::config::ConfigCache;
use crate::cache::registry::RegistryCache;
use crate::cache::store::RealmStores;
use crate::cookies::MacKey;
use crate::http::signer_health::SignerHealth;
use crate::log::Logger;
use crate::mw::proxy_token::ProxyToken;
use crate::rate::VolumeLimiters;
use crate::rate_browser::BrowserFailures;
use crate::rate_table::KeyBudget;
use crate::FrontConfig;
use nbm_proto::{SignerClient, SIGNER_FRONT_CONNECTIONS};
use nbm_store::Pool;
use nbm_types::paths::Paths;
use nbm_types::{Clock, ErrorCode, NbmError};
use std::path::PathBuf;
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;

/// Where the signer listens and the uid it must run as.
#[derive(Debug, Clone)]
pub struct SignerLink {
    pub sock: PathBuf,
    pub uid: u32,
}

/// How long a request waits for a connection to the signer.
pub const SIGNER_CONNECT_WINDOW: Duration = Duration::from_secs(2);
/// The bound on one call to the signer from a request.
pub const SIGNER_CALL_TIMEOUT: Duration = Duration::from_secs(5);

// A request's connection and its signing calls also end by its deadline
// (`crate::deadline`), which ends inside the handler's own time, so a signer that is away is
// answered, and cleaned up after, by the request itself.
const _: () = assert!(
    SIGNER_CONNECT_WINDOW.as_secs() < crate::deadline::REQUEST_DEADLINE.as_secs()
        && SIGNER_CALL_TIMEOUT.as_secs() < crate::deadline::REQUEST_DEADLINE.as_secs()
        && crate::deadline::REQUEST_DEADLINE.as_secs()
            < crate::http::serve::HANDLER_TIMEOUT.as_secs()
);

/// Request connections to the signer open at once. The signer refuses front connections
/// beyond its share; the rest of that share is left for the health watcher and the probes.
pub const SIGNER_SLOTS: usize = SIGNER_FRONT_CONNECTIONS - 8;
const _: () = assert!(SIGNER_SLOTS > 0 && SIGNER_SLOTS < SIGNER_FRONT_CONNECTIONS);
static SIGNER_SLOT: Semaphore = Semaphore::const_new(SIGNER_SLOTS);

/// A request's connection to the signer, holding one of the [`SIGNER_SLOTS`] until dropped.
pub struct SignerConn {
    client: SignerClient,
    _slot: SemaphorePermit<'static>,
}

impl std::ops::Deref for SignerConn {
    type Target = SignerClient;
    fn deref(&self) -> &SignerClient {
        &self.client
    }
}

impl std::ops::DerefMut for SignerConn {
    fn deref_mut(&mut self) -> &mut SignerClient {
        &mut self.client
    }
}

impl SignerLink {
    /// A new connection to the signer for a request, refused unless the socket belongs to
    /// `uid`. Waits for a free slot and then for the signer, both within
    /// [`SIGNER_CONNECT_WINDOW`]; each call is bounded by [`SIGNER_CALL_TIMEOUT`].
    ///
    /// # Errors
    /// No slot frees within the window, the signer is unreachable, or the socket belongs to
    /// another uid.
    pub async fn connect(&self) -> Result<SignerConn, NbmError> {
        let start = Instant::now();
        let window = crate::deadline::bounded(SIGNER_CONNECT_WINDOW);
        let slot = match tokio::time::timeout(window, SIGNER_SLOT.acquire()).await {
            Ok(Ok(p)) => p,
            Ok(Err(_)) | Err(_) => {
                return Err(NbmError::new(
                    ErrorCode::Internal,
                    None,
                    format!(
                        "all {SIGNER_SLOTS} signer connections stayed busy for {}s",
                        SIGNER_CONNECT_WINDOW.as_secs()
                    ),
                    "the signer is slow to answer; check its health and load",
                ))
            }
        };
        let client = SignerClient::connect_with_timeouts(
            &self.sock,
            self.uid,
            window.saturating_sub(start.elapsed()),
            crate::deadline::bounded(SIGNER_CALL_TIMEOUT),
        )
        .await?;
        Ok(SignerConn {
            client,
            _slot: slot,
        })
    }
}

#[cfg(test)]
#[path = "state_signer_tests.rs"]
mod signer_tests;

struct Inner {
    paths: Paths,
    token: ProxyToken,
    mac: MacKey,
    clock: Arc<dyn Clock + Send + Sync>,
    logger: Logger,
    configs: ConfigCache,
    registry: RegistryCache,
    stores: RealmStores,
    volume: VolumeLimiters,
    browser_failures: Arc<BrowserFailures>,
    signer: SignerLink,
    signer_health: SignerHealth,
    #[cfg(any(test, feature = "test-hooks"))]
    brand_reads: AtomicUsize,
    #[cfg(feature = "test-hooks")]
    conformance: crate::oidc::conformance::Conformance,
}

/// Cheap to clone; every clone shares one state.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    /// Resolves `--root` to its canonical form (SQLite refuses symbolic links in a store
    /// path), loads the proxy token, generates the MAC key and builds the caches.
    ///
    /// # Errors
    /// The root cannot be resolved, the proxy-token file is missing or malformed (the message
    /// names the path), the OS gives no randomness, or the idle-close time is zero.
    pub fn new(cfg: &FrontConfig, logger: Logger) -> Result<AppState, NbmError> {
        let root = std::fs::canonicalize(&cfg.root).map_err(|e| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!("cannot resolve --root {}: {e}", cfg.root.display()),
                "Pass an existing directory as --root.",
            )
        })?;
        let paths = Paths::new(root);
        let token = ProxyToken::load(&paths.proxy_token())?;
        let mac = MacKey::generate()?;
        let stores = RealmStores::new(paths.clone(), Pool::new(), logger.clone(), cfg.idle_close)?;
        let signer = SignerLink {
            sock: paths.signer_sock(),
            uid: cfg.signer_uid,
        };
        let counted = KeyBudget::new(logger.clone());
        Ok(Self(Arc::new(Inner {
            configs: ConfigCache::new(paths.clone(), logger.clone()),
            registry: RegistryCache::new(paths.clone(), logger.clone()),
            paths,
            token,
            mac,
            clock: Arc::clone(&cfg.clock),
            logger,
            stores,
            volume: VolumeLimiters::new(&counted),
            browser_failures: Arc::new(BrowserFailures::new(counted)),
            signer,
            signer_health: SignerHealth::up_now(),
            #[cfg(any(test, feature = "test-hooks"))]
            brand_reads: AtomicUsize::new(0),
            #[cfg(feature = "test-hooks")]
            conformance: cfg.conformance.clone(),
        })))
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn conformance(&self) -> &crate::oidc::conformance::Conformance {
        &self.0.conformance
    }

    #[must_use]
    pub fn paths(&self) -> &Paths {
        &self.0.paths
    }

    pub(crate) fn proxy_token(&self) -> &ProxyToken {
        &self.0.token
    }

    #[must_use]
    pub fn mac(&self) -> &MacKey {
        &self.0.mac
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock + Send + Sync> {
        &self.0.clock
    }

    #[must_use]
    pub fn logger(&self) -> &Logger {
        &self.0.logger
    }

    #[must_use]
    pub fn configs(&self) -> &ConfigCache {
        &self.0.configs
    }

    #[must_use]
    pub fn registry(&self) -> &RegistryCache {
        &self.0.registry
    }

    #[must_use]
    pub fn stores(&self) -> &RealmStores {
        &self.0.stores
    }

    #[must_use]
    pub fn browser_failures(&self) -> &Arc<BrowserFailures> {
        &self.0.browser_failures
    }

    #[must_use]
    pub fn volume(&self) -> &VolumeLimiters {
        &self.0.volume
    }

    #[must_use]
    pub fn signer(&self) -> &SignerLink {
        &self.0.signer
    }

    /// Up at start-up: `bind` connects to the signer before serving.
    #[must_use]
    pub fn signer_health(&self) -> &SignerHealth {
        &self.0.signer_health
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl AppState {
    /// Test hook: how many brand image files were looked up on disk.
    #[must_use]
    pub fn brand_reads(&self) -> usize {
        self.0.brand_reads.load(Ordering::Relaxed)
    }

    pub(crate) fn note_brand_read(&self) {
        self.0.brand_reads.fetch_add(1, Ordering::Relaxed);
    }
}

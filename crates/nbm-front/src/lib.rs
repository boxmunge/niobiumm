//! Front role: the public OIDC endpoints behind the reverse proxy. It answers `GET /healthz`,
//! the realm tree under `/r/{realm}` and the gate tree under `/__boxmunge/gate` (contract §3).
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");
#[cfg(all(feature = "containment-demo", not(debug_assertions)))]
compile_error!("containment-demo is for debug builds only");

/// The `Ok` value of a `Result`, or else returns its error (or what `$f` makes of it).
macro_rules! or_return {
    ($e:expr) => {
        or_return!($e, |r| r)
    };
    ($e:expr, $f:expr) => {
        match $e {
            Ok(v) => v,
            #[allow(clippy::redundant_closure_call)]
            Err(e) => return ($f)(e),
        }
    };
}

mod health;

pub mod account;
pub mod admin;
pub mod admin_busy;
mod audit_origin;
pub mod cache;
pub mod ceremony;
#[cfg(feature = "containment-demo")]
pub mod containment;
pub mod cookies;
pub mod deadline;
pub mod fault;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz_api;
pub mod gate;
pub mod http;
pub mod log;
pub mod mw;
pub mod oidc;
pub mod pages;
pub mod rate;
pub mod rate_browser;
pub mod rate_table;
pub mod rate_volume;
pub mod realm_ctx;
pub mod session;
pub mod stage;
pub mod stamp;

use http::state::AppState;
use log::{Level, Line, Logger};
use nbm_proto::{SignerClient, STOP_GRACE};
use nbm_types::{Clock, NbmError, SystemClock};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

/// A fault in front's own code, answered as one: the fix is to report it.
pub(crate) fn bug(message: impl Into<String>) -> NbmError {
    NbmError::internal(message, "report this as a bug")
}

/// The port `front` listens on (contract §2.2).
pub const PORT: u16 = 7441;

/// The contract's start-up window for the signer socket.
pub const SIGNER_WINDOW: Duration = Duration::from_secs(30);

/// How long a realm store may sit unused before its connection closes.
pub const IDLE_CLOSE: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct FrontConfig {
    pub root: PathBuf,
    /// The uid the signer socket must belong to (production: 64102).
    pub signer_uid: u32,
    pub addr: SocketAddr,
    /// How long to retry the signer socket at start-up (contract §2.2: 30 s).
    pub signer_window: Duration,
    /// How long a realm store may sit unused before it is closed ([`IDLE_CLOSE`]).
    pub idle_close: Duration,
    /// The time source for everything `front` does, its log stamps included.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The conformance-suite shims, off by default.
    #[cfg(feature = "test-hooks")]
    pub conformance: oidc::conformance::Conformance,
}

impl FrontConfig {
    /// The production logger: JSON lines on stdout, stamped by this configuration's clock.
    #[must_use]
    pub fn stdout_logger(&self) -> Logger {
        Logger::stdout_with(Arc::clone(&self.clock))
    }
}

/// The system clock, shifted by `NBM_TEST_CLOCK_OFFSET` seconds in test builds.
///
/// # Errors
/// `invalid_value` when the offset is set but not an integer.
pub fn clock_from_env() -> Result<Arc<dyn Clock + Send + Sync>, NbmError> {
    #[cfg(feature = "test-hooks")]
    if let Ok(v) = std::env::var("NBM_TEST_CLOCK_OFFSET") {
        let secs = v.parse().map_err(|_| {
            NbmError::invalid(
                "NBM_TEST_CLOCK_OFFSET is not an integer",
                "Set whole seconds.",
            )
        })?;
        return Ok(Arc::new(nbm_types::OffsetClock::new(secs)));
    }
    Ok(Arc::new(SystemClock))
}

/// Front, started: connected to the signer and bound, not yet serving.
struct Started {
    state: AppState,
    listener: TcpListener,
    local: SocketAddr,
    logger: Logger,
}

/// Builds the state (refusing a bad proxy-token file before anything waits), connects to the
/// signer (retrying for its window, then failing with an error naming the socket), binds
/// `addr` and writes the `listening` line.
async fn start(cfg: &FrontConfig, logger: Logger) -> Result<Started, NbmError> {
    let state = AppState::new(cfg, logger.clone())?;
    let signer = state.signer();
    SignerClient::connect_with_timeouts(&signer.sock, signer.uid, cfg.signer_window, health::CALL)
        .await?;
    let listener = TcpListener::bind(cfg.addr).await.map_err(|e| {
        NbmError::internal(
            format!("cannot listen on {}: {e}", cfg.addr),
            "check that the port is free",
        )
    })?;
    let local = listener.local_addr().map_err(|e| {
        NbmError::internal(
            format!("cannot read the listening address: {e}"),
            "report this as a bug",
        )
    })?;
    logger.emit(Line::new(
        Level::Info,
        "listening",
        format!("listening {local}"),
    ));
    Ok(Started {
        state,
        listener,
        local,
        logger,
    })
}

/// Serves until `shutdown` resolves, then stops accepting, lets requests in flight finish
/// for up to [`STOP_GRACE`], and returns `Ok`.
async fn serve(
    started: Started,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), NbmError> {
    let Started {
        state,
        listener,
        logger,
        ..
    } = started;
    let closer = state.stores().spawn_idle_closer();
    let watcher = http::signer_health::spawn_watcher(state.clone());
    let sweeper = rate_table::spawn_sweeper(state.clone());
    let app = http::router::build(state);
    let stopping = Arc::new(tokio::sync::Notify::new());
    let signalled = Arc::clone(&stopping);
    let stop_log = logger.clone();
    let graceful = http::serve::run(
        listener,
        app,
        logger,
        http::serve::Limits::PRODUCTION,
        async move {
            shutdown.await;
            stop_log.emit(Line::new(
                Level::Info,
                "stopping",
                "stopping: finishing requests in flight",
            ));
            signalled.notify_one();
        },
    );
    let grace = async {
        stopping.notified().await;
        tokio::time::sleep(STOP_GRACE).await;
    };
    tokio::select! {
        () = graceful => {}
        () = grace => {}
    }
    closer.abort();
    watcher.abort();
    sweeper.abort();
    Ok(())
}

/// Starts front (see [`bind`]) and serves until `shutdown` resolves. A `shutdown` during
/// start-up, while front still waits for the signer, returns `Ok` at once.
///
/// # Errors
/// A refusal to start, or a listener failure.
pub async fn run(
    cfg: FrontConfig,
    logger: Logger,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), NbmError> {
    let mut shutdown = Box::pin(shutdown);
    let started = tokio::select! {
        s = start(&cfg, logger) => s?,
        () = shutdown.as_mut() => return Ok(()),
    };
    serve(started, shutdown).await
}

/// Starts front (state, signer connection with its window, listener, `listening` line) and
/// returns the address with the server future. Once `shutdown` resolves the server stops
/// accepting, lets requests in flight finish for up to [`STOP_GRACE`], and the future
/// returns `Ok`.
///
/// # Errors
/// A refusal to start.
pub async fn bind(
    cfg: FrontConfig,
    logger: Logger,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<
    (
        SocketAddr,
        impl std::future::Future<Output = Result<(), NbmError>>,
    ),
    NbmError,
> {
    let started = start(&cfg, logger).await?;
    Ok((started.local, serve(started, shutdown)))
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;

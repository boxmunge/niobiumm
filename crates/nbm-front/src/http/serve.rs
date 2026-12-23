//! The connection loop. `front` bounds its own connections, request heads and time rather
//! than relying on the proxy, so that requests left open, or sent slowly, cannot outgrow its
//! memory (`mem_limit: 96m`, of which 32 MiB is outside SQLite; see `niobiumm`'s `heap.rs`).
//!
//! The bounds, with the worst case each one allows:
//! - [`MAX_CONNECTIONS`] open connections, each holding a read buffer of at most
//!   [`MAX_HEAD`]: 8 MiB. A connection over the cap is closed as soon as it is accepted.
//! - [`HEAD_TIMEOUT`] to send a request head, which is also how long a kept-alive
//!   connection may sit idle between requests.
//! - [`MAX_IN_FLIGHT`] requests served at once (`mw::admission`), each with a body of at most
//!   64 KiB that must arrive within [`BODY_TIMEOUT`] (`mw::body_limit`): 8 MiB.
//!
//! No thread is added: every connection is a task on the two runtime workers.
use crate::log::{Level, Line, Logger};
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// The most connections open at once.
pub const MAX_CONNECTIONS: usize = 256;
/// The most requests served at once; the rest wait up to [`IN_FLIGHT_WAIT`].
pub const MAX_IN_FLIGHT: usize = 128;
/// How long a request waits for a place among [`MAX_IN_FLIGHT`] before it is answered `503`.
pub const IN_FLIGHT_WAIT: Duration = Duration::from_secs(5);
/// The largest request head (request line and headers), in bytes. Larger heads get `431`.
pub const MAX_HEAD: usize = 32 * 1024;
/// How long a client may take to send a request head, idle time on a kept-alive connection
/// included. Longer than the proxy needs: it sends each head whole.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a request body may take to arrive once its head has been read. Answered `408`.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// The most front holds outside SQLite under these bounds, in bytes: every connection's head
/// buffer, every in-flight body, and the in-memory rate counts. `niobiumm` checks it against
/// the container's memory limit.
// Small constants only; an overflow would be a build error.
#[allow(clippy::arithmetic_side_effects, clippy::as_conversions)]
pub const BOUNDED_BYTES: u64 = (MAX_CONNECTIONS * MAX_HEAD
    + MAX_IN_FLIGHT * crate::mw::body_limit::MAX_BODY) as u64
    + crate::rate_table::MAX_COUNTS_BYTES;
/// The pause after a failed `accept` (out of descriptors, say), so the loop does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The connection-level bounds; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub connections: usize,
    pub head_timeout: Duration,
    pub max_head: usize,
}

impl Limits {
    pub(crate) const PRODUCTION: Self = Self {
        connections: MAX_CONNECTIONS,
        head_timeout: HEAD_TIMEOUT,
        max_head: MAX_HEAD,
    };
}

/// Serves `app` on `listener` until `shutdown` resolves, then stops accepting and returns
/// once every open connection has finished its request in flight.
pub(crate) async fn run(
    listener: TcpListener,
    app: Router,
    logger: Logger,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let places = Arc::new(Semaphore::new(limits.connections));
    let graceful = GracefulShutdown::new();
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.head_timeout)
        .max_buf_size(limits.max_head);
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let stream = tokio::select! {
            () = shutdown.as_mut() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    logger.emit_coalesced(
                        "accept_failed",
                        Line::new(Level::Error, "accept_failed", format!("cannot accept a connection: {e}")),
                    );
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                    continue;
                }
            },
        };
        let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
            logger.emit_coalesced(
                "connections_full",
                Line::new(
                    Level::Warn,
                    "connections_full",
                    format!(
                        "{} connections are open; closing a new one at once",
                        limits.connections
                    ),
                ),
            );
            drop(stream);
            continue;
        };
        let service = TowerToHyperService::new(app.clone());
        let conn = graceful.watch(builder.serve_connection(TokioIo::new(stream), service));
        tokio::spawn(async move {
            // A connection's own end (timeout, reset, bad head) is the client's business.
            let _ended = conn.await;
            drop(place);
        });
    }
    drop(listener);
    graceful.shutdown().await;
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;

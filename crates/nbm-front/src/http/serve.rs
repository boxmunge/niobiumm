//! The connection loop. `front` bounds its own connections, request heads and time rather
//! than relying on the proxy, so that requests left open, or sent slowly, cannot outgrow its
//! memory (`mem_limit: 96m`, of which 32 MiB is outside SQLite; see `niobiumm`'s `heap.rs`).
//!
//! The bounds, with the worst case each one allows:
//! - [`MAX_CONNECTIONS`] open connections, each holding a read buffer of at most
//!   [`MAX_HEAD`]: 8 MiB.
//! - [`HEAD_TIMEOUT`] to send a request head, which is also how long a kept-alive
//!   connection may sit idle between requests.
//! - [`BODY_PLACES`] requests with a body at once (`mw::body_limit`), each body at most
//!   64 KiB, arriving within [`BODY_TIMEOUT`] and no slower than [`BODY_MIN_RATE`] after
//!   [`BODY_GRACE`], and held until its response: 8 MiB. Bodies are
//!   read before admission, so a body sent slowly holds a body place, not a handler's.
//! - [`MAX_IN_FLIGHT`] requests served at once (`mw::admission`), each for at most
//!   [`HANDLER_TIMEOUT`].
//! - [`RESPONSE_BYTES`] of answers waiting to be written (`mw::source_share`), none larger
//!   than [`MAX_RESPONSE`]. An answer the peer stops taking must keep pace with
//!   [`WRITE_MIN_RATE`] after [`WRITE_GRACE`] and be gone within [`WRITE_LIMIT`], or the
//!   connection is closed.
//! - Each client address holds at most `mw::source_share::SOURCE_SHARE` requests at once, so
//!   one address cannot take every body place, request place or connection.
//! - When every connection place is taken, idle kept-alive connections are closed and a new
//!   connection waits up to [`PLACE_WAIT`] for a place, rather than idle ones crowding out
//!   new work.
//!
//! No thread is added: every connection is a task on the two runtime workers.
use crate::http::conn_io::{WritePace, WriteStall};
use crate::log::{Level, Line, Logger};
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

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
/// The longest a request body may take to arrive once its head has been read. Answered `408`.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a body may take before it must keep pace with [`BODY_MIN_RATE`].
pub const BODY_GRACE: Duration = Duration::from_secs(2);
/// After [`BODY_GRACE`], each byte received buys `1 / BODY_MIN_RATE` seconds more: a body
/// that falls below this many bytes per second, on average, is answered `408`.
pub const BODY_MIN_RATE: u64 = 1024;
/// The most requests with a body read or held at once; the rest wait up to
/// [`IN_FLIGHT_WAIT`], then get `503`.
pub const BODY_PLACES: usize = 128;
/// How long a request may be served once admitted. Answered `503` with `Retry-After`.
pub const HANDLER_TIMEOUT: Duration = Duration::from_secs(15);
/// The bytes of answers that may wait to be written at once, all clients together. Over it an
/// answer is replaced by `503`.
pub const RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// The largest answer front sends. A larger one is a bug, answered `500`. The admin page at
/// its fullest is the largest (`pages::admin_body`'s tests hold it under this).
pub const MAX_RESPONSE: usize = 512 * 1024;
/// How long an answer may wait on a peer that is not taking it before it must keep pace with
/// [`WRITE_MIN_RATE`].
pub const WRITE_GRACE: Duration = Duration::from_secs(5);
/// After [`WRITE_GRACE`], each byte the peer takes buys `1 / WRITE_MIN_RATE` seconds more.
pub const WRITE_MIN_RATE: u64 = 1024;
/// The longest an answer may wait on its peer at all.
pub const WRITE_LIMIT: Duration = Duration::from_secs(30);
/// How long a new connection waits for a place when every place is taken.
pub const PLACE_WAIT: Duration = Duration::from_secs(1);
/// The most new connections waiting for a place at once; more are closed at once.
pub const PLACE_WAITERS: usize = 64;
/// The most front holds outside SQLite under these bounds, in bytes: every connection's head
/// buffer, every in-flight body, the answers waiting to be written, and the in-memory rate
/// counts. `niobiumm` checks it against the container's memory limit.
// Small constants only; an overflow would be a build error.
#[allow(clippy::arithmetic_side_effects, clippy::as_conversions)]
pub const BOUNDED_BYTES: u64 = (MAX_CONNECTIONS * MAX_HEAD
    + BODY_PLACES * crate::mw::body_limit::MAX_BODY
    + RESPONSE_BYTES) as u64
    + crate::rate_table::MAX_COUNTS_BYTES;
/// The pause after a failed `accept` (out of descriptors, say), so the loop does not spin.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The connection-level bounds; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub connections: usize,
    pub head_timeout: Duration,
    pub max_head: usize,
    pub write: WritePace,
    pub place_wait: Duration,
    pub place_waiters: usize,
}

impl Limits {
    pub(crate) const PRODUCTION: Self = Self {
        connections: MAX_CONNECTIONS,
        head_timeout: HEAD_TIMEOUT,
        max_head: MAX_HEAD,
        write: WritePace {
            grace: WRITE_GRACE,
            min_rate: WRITE_MIN_RATE,
            limit: WRITE_LIMIT,
        },
        place_wait: PLACE_WAIT,
        place_waiters: PLACE_WAITERS,
    };
}

/// What every connection task shares with the accept loop.
#[derive(Clone)]
struct Conns {
    places: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
    /// Bumped to ask every open connection to close once it is idle.
    wind_down: Arc<watch::Sender<u64>>,
    stopping: Arc<AtomicBool>,
    builder: http1::Builder,
    app: Router,
    logger: Logger,
    limits: Limits,
}

impl Conns {
    fn wind_down(&self) {
        self.wind_down.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Serves `stream` holding `place` until the connection ends. A connection asked to wind
    /// down finishes the request it is on, if any, and then closes.
    async fn serve(self, stream: TcpStream, place: OwnedSemaphorePermit) {
        let mut wind_down = self.wind_down.subscribe();
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        let io = TokioIo::new(WriteStall::new(stream, self.limits.write));
        let service = TowerToHyperService::new(self.app.clone());
        let mut conn = std::pin::pin!(self.builder.serve_connection(io, service));
        let ended = tokio::select! {
            ended = conn.as_mut() => ended,
            _ = wind_down.changed() => {
                conn.as_mut().graceful_shutdown();
                conn.await
            }
        };
        // A connection's own end (timeout, reset, bad head) is the client's business, but a
        // head over the cap is logged: it usually means cookies another site set.
        if let Err(e) = ended {
            if e.is_parse_too_large() {
                self.logger.emit_coalesced(
                    "head_too_large",
                    Line::new(
                        Level::Warn,
                        "head_too_large",
                        format!(
                            "a request head over {} bytes was answered 431; large cookies set \
                             for a parent domain by another site are the usual cause",
                            self.limits.max_head
                        ),
                    )
                    .status(431),
                );
            }
        }
        drop(place);
    }

    /// A connection that arrived with every place taken: idle connections are asked to close,
    /// and it waits up to `place_wait` for a place. With too many already waiting, or none
    /// free in time, it is closed.
    fn admit_later(&self, stream: TcpStream) {
        let Ok(waiter) = Arc::clone(&self.waiters).try_acquire_owned() else {
            self.full();
            return;
        };
        self.wind_down();
        let conns = self.clone();
        tokio::spawn(async move {
            let wait = conns.limits.place_wait;
            let place = tokio::time::timeout(wait, Arc::clone(&conns.places).acquire_owned()).await;
            drop(waiter);
            match place {
                Ok(Ok(place)) => conns.serve(stream, place).await,
                _ => conns.full(),
            }
        });
    }

    fn full(&self) {
        self.logger.emit_coalesced(
            "connections_full",
            Line::new(
                Level::Warn,
                "connections_full",
                format!(
                    "{} connections are open and busy; closing a new one",
                    self.limits.connections
                ),
            ),
        );
    }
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
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.head_timeout)
        .max_buf_size(limits.max_head);
    let conns = Conns {
        places: Arc::new(Semaphore::new(limits.connections)),
        waiters: Arc::new(Semaphore::new(limits.place_waiters)),
        wind_down: Arc::new(watch::Sender::new(0)),
        stopping: Arc::new(AtomicBool::new(false)),
        builder,
        app,
        logger,
        limits,
    };
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let stream = tokio::select! {
            () = shutdown.as_mut() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(e) => {
                    conns.logger.emit_coalesced(
                        "accept_failed",
                        Line::new(Level::Error, "accept_failed", format!("cannot accept a connection: {e}")),
                    );
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                    continue;
                }
            },
        };
        match Arc::clone(&conns.places).try_acquire_owned() {
            Ok(place) => {
                tokio::spawn(conns.clone().serve(stream, place));
            }
            Err(_) => conns.admit_later(stream),
        }
    }
    drop(listener);
    // Set before the wind-down, so a connection admitted late either sees the flag or gets
    // the wind-down.
    conns.stopping.store(true, Ordering::SeqCst);
    conns.wind_down();
    let all = u32::try_from(limits.connections).unwrap_or(u32::MAX);
    let _all_closed = conns.places.acquire_many(all).await;
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;

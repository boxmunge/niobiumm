//! The layer just outside the body cap: each source's share of front, and the bytes of the
//! answers waiting to be written.
//!
//! A source is the client address the proxy forwards (`X-Forwarded-For`, trusted because the
//! proxy-token layer runs outside this one): the IPv4 address, or the IPv6 `/56` prefix. One
//! source has at most [`SOURCE_SHARE`] requests between this layer and the end of their
//! answers at once (a body being read, a request waiting for or holding a place, an answer
//! being written); up to [`SOURCE_QUEUE`] more wait up to [`SOURCE_WAIT`] for one of those,
//! and the rest get `503` with `Retry-After` at once. The share is small next to front's own
//! budgets, so one source cannot hold every body place, request place or connection, while a
//! busy office behind one address, whose requests each take milliseconds, rarely waits.
//!
//! An answer's bytes are counted from the moment it leaves the handler until the connection
//! has taken its last byte, against [`SOURCE_RESPONSE_BYTES`] for its source and
//! [`RESPONSE_BYTES`] for all sources together. The answer is
//! handed over in pieces of at most [`CHUNK`], so the connection's own buffer holds little of
//! it at a time. No answer may be larger than [`MAX_RESPONSE`]; one that is, or one whose
//! size is unknown, is a bug, logged and answered `500`. When the bytes are all taken the
//! answer is dropped and `503` sent instead (an answer is built before its size is known, so
//! waiting for bytes would hold it in memory uncounted). `GET /healthz` is exempt from both.
use crate::http::api_error::PageCode;
use crate::http::serve::{MAX_RESPONSE, RESPONSE_BYTES};
use crate::log::{Level, Line, Logger};
use crate::mw::body_limit::{busy, refusal};
use crate::mw::client_ip::parse_forwarded_for;
use crate::mw::proxy_token::is_healthz;
use crate::mw::request_id::RouteLabel;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::Route;
use hyper::body::Frame;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_layer::Layer;
use tower_service::Service;

/// The most requests one source has in front at once.
pub const SOURCE_SHARE: usize = 16;
/// The most requests of one source waiting for its share; more are refused at once.
pub const SOURCE_QUEUE: usize = 16;
/// How long a request waits for its source's share before it gets `503`.
pub const SOURCE_WAIT: Duration = Duration::from_secs(2);
/// The most answer bytes one source may have waiting to be written, a quarter of
/// [`RESPONSE_BYTES`].
pub const SOURCE_RESPONSE_BYTES: usize = RESPONSE_BYTES / 4;
/// The largest piece of an answer handed to the connection at a time.
pub const CHUNK: usize = 16 * 1024;

/// One source: an IPv4 address, an IPv6 `/56` prefix, or every request without a single
/// forwarded address (the client-IP layer refuses those; they share one place meanwhile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    V4(u32),
    V6(u64),
    Unattributed,
}

impl Source {
    fn of(parts: &Parts) -> Self {
        match parse_forwarded_for(&parts.headers) {
            Some(IpAddr::V4(a)) => Self::V4(u32::from(a)),
            // The top 56 bits, in a u64 so the shift cannot truncate them.
            Some(IpAddr::V6(a)) => Self::V6(u64::try_from(u128::from(a) >> 72).unwrap_or(0)),
            None => Self::Unattributed,
        }
    }
}

/// A source's places, how many requests use them (holding or waiting) and the bytes of its
/// answers waiting to be written.
struct Entry {
    places: Arc<Semaphore>,
    users: usize,
    bytes: usize,
}

/// The limits; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShareLimits {
    pub share: usize,
    pub queue: usize,
    pub wait: Duration,
    pub response_bytes: usize,
    pub source_bytes: usize,
    pub max_response: usize,
}

impl ShareLimits {
    pub(crate) const PRODUCTION: Self = Self {
        share: SOURCE_SHARE,
        queue: SOURCE_QUEUE,
        wait: SOURCE_WAIT,
        response_bytes: RESPONSE_BYTES,
        source_bytes: SOURCE_RESPONSE_BYTES,
        max_response: MAX_RESPONSE,
    };
}

/// Every source with a request in front, and the answer bytes. A source is listed only while
/// one of its requests is here, so the map never outgrows the open connections.
struct Shares {
    sources: Mutex<HashMap<Source, Entry>>,
    bytes: Arc<Semaphore>,
    limits: ShareLimits,
    log: Logger,
}

impl Shares {
    fn sources(&self) -> MutexGuard<'_, HashMap<Source, Entry>> {
        self.sources.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One of `source`'s places, waiting for it up to the limit; `None` when the source's
    /// queue is full or the wait ran out.
    async fn take(self: &Arc<Self>, source: Source) -> Option<Held> {
        let places = {
            let mut sources = self.sources();
            let entry = sources.entry(source).or_insert_with(|| Entry {
                places: Arc::new(Semaphore::new(self.limits.share)),
                users: 0,
                bytes: 0,
            });
            let waiting = entry.users.saturating_sub(
                self.limits
                    .share
                    .saturating_sub(entry.places.available_permits()),
            );
            if entry.places.available_permits() == 0 && waiting >= self.limits.queue {
                return None;
            }
            entry.users = entry.users.saturating_add(1);
            Arc::clone(&entry.places)
        };
        let user = User {
            shares: Arc::clone(self),
            source,
        };
        match tokio::time::timeout(self.limits.wait, places.acquire_owned()).await {
            Ok(Ok(place)) => Some(Held {
                bytes: 0,
                _place: place,
                _user: user,
            }),
            _ => None,
        }
    }
}

/// One request counted as a user of its source's entry; the entry goes with its last user.
struct User {
    shares: Arc<Shares>,
    source: Source,
}

impl Drop for User {
    fn drop(&mut self) {
        let mut sources = self.shares.sources();
        if let Some(entry) = sources.get_mut(&self.source) {
            entry.users = entry.users.saturating_sub(1);
            if entry.users == 0 {
                sources.remove(&self.source);
            }
        }
    }
}

/// A request's place in its source's share, and the bytes of its answer counted against the
/// source. The bytes and the place go before the user, so the entry is never removed while
/// either is out.
struct Held {
    bytes: usize,
    _place: OwnedSemaphorePermit,
    _user: User,
}

impl Held {
    /// Counts `n` answer bytes against the source; `false`, counting nothing, when that would
    /// take it over its bytes.
    fn count_bytes(&mut self, n: usize) -> bool {
        let shares = &self._user.shares;
        let mut sources = shares.sources();
        let Some(entry) = sources.get_mut(&self._user.source) else {
            return false;
        };
        let total = entry.bytes.saturating_add(n);
        if total > shares.limits.source_bytes {
            return false;
        }
        entry.bytes = total;
        self.bytes = n;
        true
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut sources = self._user.shares.sources();
        if let Some(entry) = sources.get_mut(&self._user.source) {
            entry.bytes = entry.bytes.saturating_sub(self.bytes);
        }
    }
}

/// The layer with front's limits.
pub fn layer(
    log: Logger,
) -> impl Layer<
    Route,
    Service: Service<Request, Response = Response, Error = Infallible, Future: Send>
                 + Clone
                 + Send
                 + Sync
                 + 'static,
> + Clone
       + Send
       + Sync
       + 'static {
    layer_with(log, ShareLimits::PRODUCTION)
}

pub(crate) fn layer_with(
    log: Logger,
    limits: ShareLimits,
) -> impl Layer<
    Route,
    Service: Service<Request, Response = Response, Error = Infallible, Future: Send>
                 + Clone
                 + Send
                 + Sync
                 + 'static,
> + Clone
       + Send
       + Sync
       + 'static {
    let shares = Arc::new(Shares {
        sources: Mutex::new(HashMap::new()),
        bytes: Arc::new(Semaphore::new(limits.response_bytes)),
        limits,
        log,
    });
    from_fn_with_state(shares, middleware)
}

async fn middleware(State(shares): State<Arc<Shares>>, req: Request, next: Next) -> Response {
    if is_healthz(&req) {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let head = head_of(&parts);
    let Some(held) = shares.take(Source::of(&parts)).await else {
        return busy(&head);
    };
    let resp = next.run(Request::from_parts(parts, body)).await;
    count_answer(&shares, &head, held, resp).await
}

/// Hands `resp` on with its bytes counted until the connection has taken them, keeping the
/// request's place (`held`) until then too.
async fn count_answer(shares: &Shares, head: &Parts, mut held: Held, resp: Response) -> Response {
    let size = resp.body().size_hint().exact();
    let Some(size) = size.and_then(|n| usize::try_from(n).ok()) else {
        return wiring_bug(shares, head, &resp, "an answer has no exact size");
    };
    if size > shares.limits.max_response {
        return wiring_bug(shares, head, &resp, "an answer is larger than MAX_RESPONSE");
    }
    if !held.count_bytes(size) {
        return busy(head);
    }
    let bytes = match u32::try_from(size) {
        Ok(0) => None,
        Ok(n) => match Arc::clone(&shares.bytes).try_acquire_many_owned(n) {
            Ok(p) => Some(p),
            Err(_) => {
                shares.log.emit_coalesced(
                    "responses_full",
                    Line::new(
                        Level::Warn,
                        "responses_full",
                        "the bytes for answers waiting to be written are all taken; answering 503",
                    ),
                );
                return busy(head);
            }
        },
        Err(_) => return wiring_bug(shares, head, &resp, "an answer's size does not fit u32"),
    };
    let (parts, body) = resp.into_parts();
    // A body with an exact size and no stream behind it: collecting it does not wait.
    let Ok(whole) = axum::body::to_bytes(body, size).await else {
        let resp = Response::from_parts(parts, Body::empty());
        return wiring_bug(shares, head, &resp, "an answer's body could not be read");
    };
    let paced = Paced {
        rest: whole,
        _held: Some((held, bytes)),
    };
    Response::from_parts(parts, Body::new(paced))
}

fn wiring_bug(shares: &Shares, head: &Parts, resp: &Response, what: &'static str) -> Response {
    let mut line = Line::new(Level::Error, "wiring_bug", what).status(500);
    if let Some(r) = resp.extensions().get::<RouteLabel>() {
        line = line.route(r.0.to_string());
    }
    shares.log.emit(line);
    refusal(
        head,
        StatusCode::INTERNAL_SERVER_ERROR,
        PageCode::Unavailable,
    )
}

/// What a refusal needs from the request: its headers and the CSP nonce.
fn head_of(parts: &Parts) -> Parts {
    let mut head = Request::new(()).into_parts().0;
    head.headers.clone_from(&parts.headers);
    if let Some(nonce) = parts.extensions.get::<crate::mw::headers::CspNonce>() {
        head.extensions.insert(nonce.clone());
    }
    head
}

/// An answer handed out in pieces of at most [`CHUNK`]; its place and bytes are let go once
/// the last piece has been taken, or when the connection drops it.
struct Paced {
    rest: Bytes,
    _held: Option<(Held, Option<OwnedSemaphorePermit>)>,
}

impl HttpBody for Paced {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.rest.is_empty() {
            self._held = None;
            return Poll::Ready(None);
        }
        let n = self.rest.len().min(CHUNK);
        // A copy, so the connection's buffer never keeps the whole answer alive.
        let piece = Bytes::copy_from_slice(self.rest.get(..n).unwrap_or_default());
        self.rest = self.rest.slice(n..);
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(u64::try_from(self.rest.len()).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
#[path = "source_share_tests.rs"]
mod tests;

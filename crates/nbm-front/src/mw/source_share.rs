//! The layer just outside the body cap: each source's share of front, and the bytes of the
//! answers waiting to be written.
//!
//! A source is the client address the client-IP layer resolved (outside this one): the IPv4
//! address, or the IPv6 `/56` prefix. Each share bounds the requests between this layer and
//! the end of their answers (a body being read, a request waiting for or holding a place, an
//! answer being written); a few more wait up to [`SOURCE_WAIT`] for one of those, and the rest
//! get `503` with `Retry-After` at once. There are four kinds of share:
//! - a source's share for requests with a body: [`BODY_SHARE`] at once, [`BODY_QUEUE`]
//!   waiting, so a source holds only a small part of the body places;
//! - a source's share for ordinary requests without a body: [`SOURCE_SHARE`] at once,
//!   [`SOURCE_QUEUE`] waiting;
//! - a source's share for light requests, `GET`s with no body whose small answers take about
//!   a millisecond (the gate check, discovery and JWKS): [`LIGHT_SHARE`] at once,
//!   [`LIGHT_QUEUE`] waiting, so a page loading many gated assets at once, or an office behind
//!   one address, is served;
//! - an app client's share: a back-channel request whose client secret (or access token)
//!   verifies is moved by its handler from its source's share to its client's
//!   ([`ShareTicket::to_client`]): [`CLIENT_SHARE`] at once, [`CLIENT_QUEUE`] waiting. Apps
//!   that reach front from one address (a container network's gateway, say) are not counted
//!   as one browser, and a request that does not authenticate stays in its source's share.
//!
//! Every share is small next to front's own budgets, so one source cannot hold every body
//! place, request place or connection: filling the body places takes
//! `BODY_PLACES / BODY_SHARE` sources.
//!
//! An answer's bytes are counted from the moment it leaves the handler until the connection
//! has taken its last byte, against [`SOURCE_RESPONSE_BYTES`] for its share and
//! [`RESPONSE_BYTES`] for all shares together. A request is admitted only while both are
//! under their budget; over either it gets `503` before its handler runs. A handler about to
//! build one of the largest answers (the admin pages, once the member is known to be a realm
//! admin) reserves [`MAX_RESPONSE`] first ([`ShareTicket::reserve_largest_answer`]), so a
//! burst of them is held to the budget before any is built. Bytes are only ever counted
//! against a request that holds its place, and given back when that hold goes, whichever way
//! the request ends. An answer the
//! handler has built is always sent, and counted, even when it takes the bytes past the
//! budget: it may record a change already committed (a rotated refresh token, a new session),
//! so it is never dropped. The answer is handed over in pieces of at most [`CHUNK`], so the
//! connection's own buffer holds little of it at a time. No answer may be larger than
//! [`MAX_RESPONSE`]; one that is, or one whose size is unknown, is a bug, logged and answered
//! `500`. `GET /healthz` is exempt from all of this.
use crate::http::api_error::PageCode;
use crate::http::serve::{MAX_RESPONSE, RESPONSE_BYTES};
use crate::log::{Level, Line, Logger};
use crate::mw::body_limit::{busy, refusal};
use crate::mw::proxy_token::is_healthz;
use crate::mw::request_id::{ClientIp, RouteLabel};
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::Route;
use hyper::body::Frame;
use nbm_types::{ClientId, RealmId};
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

/// The most requests with a body one source has in front at once.
pub const BODY_SHARE: usize = 8;
/// The most requests with a body of one source waiting for its share.
pub const BODY_QUEUE: usize = 8;
/// The most ordinary requests one source has in front at once.
pub const SOURCE_SHARE: usize = 16;
/// The most ordinary requests of one source waiting for its share; more are refused at once.
pub const SOURCE_QUEUE: usize = 16;
/// The most light requests one source has in front at once.
pub const LIGHT_SHARE: usize = 32;
/// The most light requests of one source waiting for its share.
pub const LIGHT_QUEUE: usize = 96;
/// The most authenticated back-channel requests one app client has in front at once.
pub const CLIENT_SHARE: usize = 32;
/// The most authenticated back-channel requests of one app client waiting for its share.
pub const CLIENT_QUEUE: usize = 32;
/// How long a request waits for its share before it gets `503`.
pub const SOURCE_WAIT: Duration = Duration::from_secs(2);
/// The answer bytes one share may have waiting to be written before its new requests are
/// refused, a quarter of [`RESPONSE_BYTES`].
pub const SOURCE_RESPONSE_BYTES: usize = RESPONSE_BYTES / 4;
/// The largest piece of an answer handed to the connection at a time.
pub const CHUNK: usize = 8 * 1024;

/// A source: an IPv4 address or an IPv6 `/56` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    V4(u32),
    V6(u64),
}

impl Source {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(u32::from(a)),
            // The top 56 bits, in a u64 so the shift cannot truncate them.
            IpAddr::V6(a) => Self::V6(u64::try_from(u128::from(a) >> 72).unwrap_or(0)),
        }
    }
}

/// What a share is held under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Ordinary(Source),
    Light(Source),
    Body(Source),
    Client(RealmId, ClientId),
}

/// The requests a share has at once, and how many more may wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Places {
    pub share: usize,
    pub queue: usize,
}

/// The limits; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShareLimits {
    pub ordinary: Places,
    pub light: Places,
    pub body: Places,
    pub client: Places,
    pub wait: Duration,
    pub response_bytes: usize,
    pub source_bytes: usize,
    pub max_response: usize,
}

impl ShareLimits {
    pub(crate) const PRODUCTION: Self = Self {
        ordinary: Places {
            share: SOURCE_SHARE,
            queue: SOURCE_QUEUE,
        },
        light: Places {
            share: LIGHT_SHARE,
            queue: LIGHT_QUEUE,
        },
        body: Places {
            share: BODY_SHARE,
            queue: BODY_QUEUE,
        },
        client: Places {
            share: CLIENT_SHARE,
            queue: CLIENT_QUEUE,
        },
        wait: SOURCE_WAIT,
        response_bytes: RESPONSE_BYTES,
        source_bytes: SOURCE_RESPONSE_BYTES,
        max_response: MAX_RESPONSE,
    };

    fn places(&self, key: &Key) -> Places {
        match key {
            Key::Ordinary(_) => self.ordinary,
            Key::Light(_) => self.light,
            Key::Body(_) => self.body,
            Key::Client(..) => self.client,
        }
    }
}

/// A share's places, how many requests use them (holding or waiting) and the bytes of its
/// answers waiting to be written.
struct Entry {
    places: Arc<Semaphore>,
    users: usize,
    bytes: usize,
}

/// Every share with a request in front, and the answer bytes of all of them. A share is
/// listed only while one of its requests is here, so the map never outgrows the open
/// connections.
struct Table {
    entries: HashMap<Key, Entry>,
    bytes: usize,
}

struct Shares {
    table: Mutex<Table>,
    limits: ShareLimits,
    log: Logger,
}

impl Shares {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a new request may be admitted to `key`'s share: the answer bytes waiting, for
    /// that share and in all, are under their budgets.
    fn bytes_allow(&self, table: &Table, key: &Key) -> bool {
        if table.bytes >= self.limits.response_bytes {
            self.log.emit_coalesced(
                "responses_full",
                Line::new(
                    Level::Warn,
                    "responses_full",
                    "the bytes for answers waiting to be written are all taken; answering new requests 503",
                ),
            );
            return false;
        }
        table
            .entries
            .get(key)
            .is_none_or(|e| e.bytes < self.limits.source_bytes)
    }

    /// One of `key`'s places, waiting for it up to the limit; `None` when the share's queue is
    /// full, its answer bytes are, or the wait ran out. Nothing but the user count is changed
    /// before the wait, and the user count goes with `User`, so dropping the wait leaves
    /// nothing behind.
    async fn take(self: &Arc<Self>, key: Key) -> Option<Held> {
        let places = {
            let mut table = self.table();
            if !self.bytes_allow(&table, &key) {
                return None;
            }
            let limit = self.limits.places(&key);
            let entry = table.entries.entry(key).or_insert_with(|| Entry {
                places: Arc::new(Semaphore::new(limit.share)),
                users: 0,
                bytes: 0,
            });
            let free = entry.places.available_permits();
            let waiting = entry.users.saturating_sub(limit.share.saturating_sub(free));
            if free == 0 && waiting >= limit.queue {
                return None;
            }
            entry.users = entry.users.saturating_add(1);
            Arc::clone(&entry.places)
        };
        let user = User {
            shares: Arc::clone(self),
            key,
        };
        let wait = crate::deadline::bounded(self.limits.wait);
        let place = tokio::time::timeout(wait, places.acquire_owned())
            .await
            .ok()?
            .ok()?;
        Some(Held {
            bytes: 0,
            _place: place,
            user,
        })
    }

    /// Lets go of `n` answer bytes counted against `key`'s share and the total.
    fn release(&self, key: &Key, n: usize) {
        let mut table = self.table();
        table.bytes = table.bytes.saturating_sub(n);
        if let Some(entry) = table.entries.get_mut(key) {
            entry.bytes = entry.bytes.saturating_sub(n);
        }
    }
}

/// One request counted as a user of its share's entry; the entry goes with its last user.
struct User {
    shares: Arc<Shares>,
    key: Key,
}

impl Drop for User {
    fn drop(&mut self) {
        let mut table = self.shares.table();
        let Some(entry) = table.entries.get_mut(&self.key) else {
            return;
        };
        entry.users = entry.users.saturating_sub(1);
        if entry.users > 0 {
            return;
        }
        let left = entry.bytes;
        table.entries.remove(&self.key);
        if left > 0 {
            // Every hold gives its bytes back before its user goes, so this is a counting bug:
            // logged, and the total corrected so it cannot outlive the share.
            table.bytes = table.bytes.saturating_sub(left);
            drop(table);
            let what = "a share went with answer bytes still counted against it";
            self.shares
                .log
                .emit(Line::new(Level::Error, "wiring_bug", what).status(500));
        }
    }
}

/// A request's place in its share, and the bytes of its answer counted against the share and
/// the total. The bytes and the place go before the user, so the entry is never removed while
/// either is out.
struct Held {
    bytes: usize,
    _place: OwnedSemaphorePermit,
    user: User,
}

impl Held {
    /// Counts the answer's `n` bytes against the share and the total in place of what was
    /// reserved at admission, whatever they hold already.
    fn count_bytes(&mut self, n: usize) {
        let shares = Arc::clone(&self.user.shares);
        shares.release(&self.user.key, self.bytes);
        let mut table = shares.table();
        table.bytes = table.bytes.saturating_add(n);
        if let Some(entry) = table.entries.get_mut(&self.user.key) {
            entry.bytes = entry.bytes.saturating_add(n);
        }
        self.bytes = n;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.user.shares.release(&self.user.key, self.bytes);
        }
    }
}

/// A request's hold on its share, in the request's extensions: a back-channel handler moves
/// it to the app client's share once the client has authenticated.
#[derive(Clone)]
pub struct ShareTicket {
    slot: Arc<Mutex<Option<Held>>>,
    shares: Arc<Shares>,
}

/// The app client's share has no place for the request; the request is answered `503` with
/// `Retry-After` (this layer writes that answer, whatever the handler returns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientShareFull;

/// The answer bytes are taken; the request is answered `503` with `Retry-After` (this layer
/// writes that answer, whatever the handler returns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerBytesFull;

impl ShareTicket {
    fn slot(&self) -> MutexGuard<'_, Option<Held>> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the request holds a place in an app client's share.
    #[cfg(test)]
    pub(crate) fn on_client_share(&self) -> bool {
        self.slot()
            .as_ref()
            .is_some_and(|h| matches!(h.user.key, Key::Client(..)))
    }

    /// Moves the request from its source's share to app client `client`'s in `realm`: the
    /// source's place is let go first, then the client's is waited for as any share's is.
    /// Call it once the client's secret (or access token) has verified, and before the
    /// request changes anything: on [`ClientShareFull`] its answer is replaced by `503`.
    ///
    /// # Errors
    /// [`ClientShareFull`] when the client's share has no place within the wait.
    pub async fn to_client(&self, realm: RealmId, client: ClientId) -> Result<(), ClientShareFull> {
        let key = Key::Client(realm, client);
        {
            let mut slot = self.slot();
            if slot.as_ref().is_some_and(|h| h.user.key == key) {
                return Ok(());
            }
            *slot = None;
        }
        let held = self.shares.take(key).await.ok_or(ClientShareFull)?;
        *self.slot() = Some(held);
        Ok(())
    }

    /// Counts the largest answer ([`MAX_RESPONSE`]) against the request's share and the total
    /// before the handler builds an answer that may be that large; the answer's own size
    /// replaces it once built. Call it only once the request is known to need it (the realm
    /// admin pages, after the admin check), so a request nobody has authenticated never holds
    /// answer bytes.
    ///
    /// # Errors
    /// [`AnswerBytesFull`] when the share's or the total's answer bytes are at their budget;
    /// the request lets go of its place and is answered `503`.
    pub fn reserve_largest_answer(&self) -> Result<(), AnswerBytesFull> {
        let mut slot = self.slot();
        let Some(held) = slot.as_mut() else {
            return Err(AnswerBytesFull);
        };
        let n = self.shares.limits.max_response;
        let mut table = self.shares.table();
        if !self.shares.bytes_allow(&table, &held.user.key) {
            drop(table);
            // Its hold gives back what it counted; the slot lock is held, the table's is not.
            *slot = None;
            return Err(AnswerBytesFull);
        }
        table.bytes = table.bytes.saturating_add(n);
        if let Some(entry) = table.entries.get_mut(&held.user.key) {
            entry.bytes = entry.bytes.saturating_add(n);
        }
        held.bytes = held.bytes.saturating_add(n);
        Ok(())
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
        table: Mutex::new(Table {
            entries: HashMap::new(),
            bytes: 0,
        }),
        limits,
        log,
    });
    from_fn_with_state(shares, middleware)
}

/// A `GET` front answers in about a millisecond with a small answer: the gate check, and a
/// realm's discovery document and JWKS.
fn is_light(parts: &Parts) -> bool {
    if parts.method != Method::GET {
        return false;
    }
    let path = parts.uri.path();
    path == "/gate/check"
        || path
            .strip_prefix("/r/")
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(_, tail)| matches!(tail, "jwks" | ".well-known/openid-configuration"))
}

/// The share a request is held under: a request with a body still to be read is held under
/// its source's body share whatever its route, so a light place is only ever held by a `GET`
/// with no body.
fn key_for(parts: &Parts, bodiless: bool, source: Source) -> Key {
    if !bodiless {
        Key::Body(source)
    } else if is_light(parts) {
        Key::Light(source)
    } else {
        Key::Ordinary(source)
    }
}

async fn middleware(State(shares): State<Arc<Shares>>, req: Request, next: Next) -> Response {
    if is_healthz(&req) {
        return next.run(req).await;
    }
    // Every wait from here to the commit point takes its time from this deadline.
    crate::deadline::within(share(shares, req, next)).await
}

async fn share(shares: Arc<Shares>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let head = head_of(&parts);
    let Some(ClientIp(ip)) = parts.extensions.get::<ClientIp>().copied() else {
        let what = "the client address is missing: the client-IP layer must run outside the source-share layer";
        return wiring_bug(&shares, &head, None, what);
    };
    let key = key_for(&parts, body.is_end_stream(), Source::of(ip));
    let Some(held) = shares.take(key).await else {
        return busy(&head);
    };
    let ticket = ShareTicket {
        slot: Arc::new(Mutex::new(Some(held))),
        shares: Arc::clone(&shares),
    };
    parts.extensions.insert(ticket.clone());
    let resp = next.run(Request::from_parts(parts, body)).await;
    // Taken out of the slot, so a copy of the ticket left anywhere keeps nothing.
    let held = ticket.slot().take();
    match held {
        Some(held) => count_answer(&shares, &head, held, resp).await,
        // The handler moved the request to a client share that had no place for it, or found
        // the answer bytes taken.
        None => busy(&head),
    }
}

/// Hands `resp` on with its bytes counted until the connection has taken them, keeping the
/// request's place (`held`) until then too.
async fn count_answer(shares: &Shares, head: &Parts, mut held: Held, resp: Response) -> Response {
    let size = resp.body().size_hint().exact();
    let Some(size) = size.and_then(|n| usize::try_from(n).ok()) else {
        return wiring_bug(shares, head, Some(&resp), "an answer has no exact size");
    };
    if size > shares.limits.max_response {
        let what = "an answer is larger than MAX_RESPONSE";
        return wiring_bug(shares, head, Some(&resp), what);
    }
    held.count_bytes(size);
    let (parts, body) = resp.into_parts();
    // A body with an exact size and no stream behind it: collecting it does not wait.
    let Ok(whole) = axum::body::to_bytes(body, size).await else {
        let resp = Response::from_parts(parts, Body::empty());
        let what = "an answer's body could not be read";
        return wiring_bug(shares, head, Some(&resp), what);
    };
    let paced = Paced {
        rest: whole,
        _held: Some(held),
    };
    Response::from_parts(parts, Body::new(paced))
}

fn wiring_bug(
    shares: &Shares,
    head: &Parts,
    resp: Option<&Response>,
    what: &'static str,
) -> Response {
    let mut line = Line::new(Level::Error, "wiring_bug", what).status(500);
    if let Some(r) = resp.and_then(|r| r.extensions().get::<RouteLabel>()) {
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
    _held: Option<Held>,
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

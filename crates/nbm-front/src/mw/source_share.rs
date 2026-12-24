//! The layer just outside the body cap: each source's share of front, and the bytes of the
//! answers waiting to be written.
//!
//! A source is the client address the client-IP layer resolved (outside this one): the IPv4
//! address, or the IPv6 `/56` prefix. Each share bounds the requests between this layer and
//! the end of their answers (a body being read, a request waiting for or holding a place, an
//! answer being written); a few more wait up to [`SOURCE_WAIT`] for one of those, and the rest
//! get `503` with `Retry-After` at once. There are four kinds of share:
//! - a source's share for requests with a body: [`BODY_SHARE`] at once, [`BODY_QUEUE`]
//!   waiting, so a source holds only a small part of the body places. An app's back-channel
//!   `POST` holds it only while its body is read, then moves to its ordinary share;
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
//! An IPv6 source's request also holds a place in its `/48`'s share of the same kind
//! ([`WIDE_BODY_SHARE`], [`WIDE_SOURCE_SHARE`], [`WIDE_LIGHT_SHARE`] at once, each with its
//! queue), so the many `/56`s of one allocation add up to a little more than one source.
//!
//! Every share is small next to front's own budgets, so one source or `/48` cannot hold every
//! body place, request place or connection: filling the body places takes
//! `BODY_PLACES / BODY_SHARE` sources, or `BODY_PLACES / WIDE_BODY_SHARE` IPv6 `/48`s.
//!
//! An answer's bytes are counted from the moment it leaves the handler until the connection
//! has taken its last byte, against [`SOURCE_RESPONSE_BYTES`] for its share
//! ([`WIDE_RESPONSE_BYTES`] for a `/48`'s) and `RESPONSE_BYTES` for all shares together. Only
//! the buffer front still holds is counted: a large answer the connection has taken half of
//! is copied down to what is left. A request is admitted only while each is under its budget;
//! over one it gets `503` before its handler runs. A handler about to build one of the largest
//! answers (the admin pages, once the member is known to be a realm admin) reserves
//! `MAX_RESPONSE` first ([`ShareTicket::reserve_largest_answer`]), so a burst of them is held
//! to the budget before any is built. One realm's reserved and unwritten largest answers never
//! pass [`REALM_RESPONSE_BYTES`] (one largest answer), and every realm's together never pass
//! [`ADMIN_RESPONSE_BYTES`] (three), so the rest of the budget is only ever taken by requests
//! that reserve nothing, and two realms always leave room for a third realm's page. Bytes are only
//! ever counted against a request that holds its place, and given back when that hold goes,
//! whichever way the request ends. An answer the handler has built is always sent, and
//! counted, even when it takes the bytes past the budget: it may record a change already
//! committed (a rotated refresh token, a new session), so it is never dropped. The answer is
//! handed over in pieces of at most [`CHUNK`], so the connection's own buffer holds little of
//! it at a time. No answer may be larger than `MAX_RESPONSE`; one that is, or one whose size
//! is unknown, is a bug, logged and answered `500`. `GET /healthz` is exempt from all of this.
use crate::http::api_error::PageCode;
use crate::log::{Level, Line, Logger};
use crate::mw::body_limit::{busy, is_page_load, refusal};
use crate::mw::proxy_token::is_healthz;
use crate::mw::request_id::{ClientIp, RouteLabel};
use axum::body::HttpBody;
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::Route;
use nbm_types::{ClientId, RealmId};
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_layer::Layer;
use tower_service::Service;

pub use keys::QueueSource;
pub(crate) use keys::ShareLimits;
use keys::{is_back_channel, key_for, Key, Source};
#[cfg(test)]
use keys::{is_light, Places};
pub use keys::{
    ADMIN_RESPONSE_BYTES, BODY_QUEUE, BODY_SHARE, CLIENT_QUEUE, CLIENT_SHARE, LIGHT_QUEUE,
    LIGHT_SHARE, REALM_RESPONSE_BYTES, SOURCE_QUEUE, SOURCE_RESPONSE_BYTES, SOURCE_SHARE,
    SOURCE_WAIT, WIDE_BODY_QUEUE, WIDE_BODY_SHARE, WIDE_LIGHT_QUEUE, WIDE_LIGHT_SHARE,
    WIDE_RESPONSE_BYTES, WIDE_SOURCE_QUEUE, WIDE_SOURCE_SHARE,
};

/// The largest piece of an answer handed to the connection at a time.
pub const CHUNK: usize = 8 * 1024;

#[path = "source_share_keys.rs"]
mod keys;
#[path = "source_share_paced.rs"]
mod paced;

/// A share's places, how many requests use them (holding or waiting) and the bytes of its
/// answers waiting to be written.
struct Entry {
    places: Arc<Semaphore>,
    users: usize,
    bytes: usize,
}

/// Every share with a request in front, the answer bytes of all of them, the bytes each
/// realm's largest answers hold, and those of every realm together. A share is listed only
/// while one of its requests is here, and a realm only while it holds bytes, so the maps never
/// outgrow the open connections.
struct Table {
    entries: HashMap<Key, Entry>,
    realms: HashMap<RealmId, usize>,
    reserved: usize,
    bytes: usize,
}

impl Table {
    /// Moves what a hold counts from `from` to `to` bytes, against its shares, its realm (if
    /// it reserved a largest answer for one) and the total.
    fn recount(
        &mut self,
        keys: [Option<&Key>; 2],
        realm: Option<&RealmId>,
        from: usize,
        to: usize,
    ) {
        let shift = |n: usize| n.saturating_sub(from).saturating_add(to);
        self.bytes = shift(self.bytes);
        for key in keys.into_iter().flatten() {
            if let Some(entry) = self.entries.get_mut(key) {
                entry.bytes = shift(entry.bytes);
            }
        }
        if let Some(realm) = realm {
            self.reserved = shift(self.reserved);
            let now = shift(self.realms.get(realm).copied().unwrap_or(0));
            if now == 0 {
                self.realms.remove(realm);
            } else {
                self.realms.insert(*realm, now);
            }
        }
    }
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

    /// Whether a new request may be admitted to `keys`' shares: the answer bytes waiting, for
    /// each share and in all, are under their budgets.
    fn bytes_allow(&self, table: &Table, keys: [Option<&Key>; 2]) -> bool {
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
        keys.into_iter().flatten().all(|key| {
            table
                .entries
                .get(key)
                .is_none_or(|e| e.bytes < self.limits.bytes_cap(key))
        })
    }

    /// Counts one more user of `key`'s share, unless its places and queue are all taken.
    fn enter(&self, table: &mut Table, key: Key) -> Option<Arc<Semaphore>> {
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
        Some(Arc::clone(&entry.places))
    }

    /// One of `key`'s places and, for an IPv6 source, one of its `/48`'s, waiting for them up
    /// to the limit; `None` when either share's queue is full, either's answer bytes are, or
    /// the wait ran out. A request counts as a user of the `/48` share from the start, so the
    /// requests of one `/48`, holding or waiting at either share, never pass that share's
    /// places and queue. Nothing but the user counts is changed before the wait, and they go
    /// with each `User`, so dropping the wait leaves nothing behind.
    async fn take(self: &Arc<Self>, key: Key) -> Option<Held> {
        let wide_key = key.wide();
        let (places, wide_places) = {
            let mut table = self.table();
            if !self.bytes_allow(&table, [Some(&key), wide_key.as_ref()]) {
                return None;
            }
            let places = self.enter(&mut table, key)?;
            let user = User {
                shares: Arc::clone(self),
                key,
            };
            let wide = match wide_key {
                Some(w) => match self.enter(&mut table, w) {
                    Some(p) => Some((
                        p,
                        User {
                            shares: Arc::clone(self),
                            key: w,
                        },
                    )),
                    None => {
                        drop(table);
                        drop(user);
                        return None;
                    }
                },
                None => None,
            };
            ((places, user), wide)
        };
        let wait = crate::deadline::bounded(self.limits.wait);
        let claims = tokio::time::timeout(wait, async move {
            let (places, user) = places;
            let narrow = Claim {
                _place: places.acquire_owned().await.ok()?,
                user,
            };
            let wide = match wide_places {
                Some((places, user)) => Some(Claim {
                    _place: places.acquire_owned().await.ok()?,
                    user,
                }),
                None => None,
            };
            Some((narrow, wide))
        });
        let (narrow, wide) = claims.await.ok()??;
        Some(Held {
            bytes: 0,
            realm: None,
            narrow,
            wide,
        })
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

/// A place in one share; the place goes before the user, so the entry is never removed while
/// it is out.
struct Claim {
    _place: OwnedSemaphorePermit,
    user: User,
}

/// A request's place in its share (and in its `/48`'s, for an IPv6 source), and the bytes of
/// its answer counted against them, its realm and the total. The bytes go before the places.
struct Held {
    bytes: usize,
    realm: Option<RealmId>,
    narrow: Claim,
    wide: Option<Claim>,
}

impl Held {
    fn keys(&self) -> [Option<&Key>; 2] {
        [
            Some(&self.narrow.user.key),
            self.wide.as_ref().map(|w| &w.user.key),
        ]
    }

    fn shares(&self) -> Arc<Shares> {
        Arc::clone(&self.narrow.user.shares)
    }

    /// Counts `n` bytes in place of whatever the hold counts now (a reservation, or the part
    /// of its answer the connection has not taken yet).
    fn count_bytes(&mut self, n: usize) {
        let shares = self.shares();
        shares
            .table()
            .recount(self.keys(), self.realm.as_ref(), self.bytes, n);
        self.bytes = n;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.count_bytes(0);
        }
    }
}

/// A request's hold on its share, in the request's extensions: a back-channel request is
/// moved to its ordinary share once its body is read, and its handler moves it on to the app
/// client's share once the client has authenticated.
#[derive(Clone)]
pub struct ShareTicket {
    slot: Arc<Mutex<Option<Held>>>,
    shares: Arc<Shares>,
    /// Where a back-channel request goes once its body has been read.
    after_body: Option<Key>,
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
            .is_some_and(|h| matches!(h.narrow.user.key, Key::Client(..)))
    }

    /// Moves the request to `key`'s share: its place is let go first, then the new one is
    /// waited for as any share's is. `false` when the new share has no place within the wait.
    async fn move_to(&self, key: Key) -> bool {
        {
            let mut slot = self.slot();
            if slot.as_ref().is_some_and(|h| h.narrow.user.key == key) {
                return true;
            }
            *slot = None;
        }
        let Some(held) = self.shares.take(key).await else {
            return false;
        };
        *self.slot() = Some(held);
        true
    }

    /// Moves the request from its source's share to app client `client`'s in `realm`: the
    /// source's place is let go first, then the client's is waited for as any share's is.
    /// Call it once the client's secret (or access token) has verified, and before the
    /// request changes anything: on [`ClientShareFull`] its answer is replaced by `503`.
    ///
    /// # Errors
    /// [`ClientShareFull`] when the client's share has no place within the wait.
    pub async fn to_client(&self, realm: RealmId, client: ClientId) -> Result<(), ClientShareFull> {
        if self.move_to(Key::Client(realm, client)).await {
            Ok(())
        } else {
            Err(ClientShareFull)
        }
    }

    /// Called once the request's body has been read whole: a back-channel request leaves its
    /// source's body share for its ordinary share, so the body share bounds only bodies being
    /// read. Other requests stay where they are.
    ///
    /// # Errors
    /// [`ClientShareFull`] when the ordinary share has no place within the wait; the request
    /// is answered `503`.
    pub(crate) async fn body_read(&self) -> Result<(), ClientShareFull> {
        match self.after_body {
            Some(key) if !self.move_to(key).await => Err(ClientShareFull),
            _ => Ok(()),
        }
    }

    /// Counts the largest answer ([`MAX_RESPONSE`]) against the request's share, `realm` and
    /// the total before the handler builds an answer that may be that large; the answer's own
    /// size replaces it once built, and is counted against `realm` until written. Call it only
    /// once the request is known to need it (the realm admin pages, after the admin check), so
    /// a request nobody has authenticated never holds answer bytes.
    ///
    /// # Errors
    /// [`AnswerBytesFull`] when the share's or the total's answer bytes are at their budget,
    /// or the realm's largest answers would pass [`REALM_RESPONSE_BYTES`]; the request lets go
    /// of its place and is answered `503`.
    pub fn reserve_largest_answer(&self, realm: RealmId) -> Result<(), AnswerBytesFull> {
        let mut slot = self.slot();
        let Some(held) = slot.as_mut() else {
            return Err(AnswerBytesFull);
        };
        let n = self.shares.limits.max_response;
        let mut table = self.shares.table();
        let other_realm = held.realm.is_some_and(|r| r != realm);
        let realm_now = table.realms.get(&realm).copied().unwrap_or(0);
        let realm_fits = realm_now.saturating_add(n) <= self.shares.limits.realm_bytes;
        // What this hold counts now leaves the realms' total below, so it is not counted twice.
        let others =
            table
                .reserved
                .saturating_sub(if held.realm.is_some() { held.bytes } else { 0 });
        let admin_fits =
            others.saturating_add(held.bytes).saturating_add(n) <= self.shares.limits.admin_bytes;
        if !realm_fits {
            self.shares.log.emit_coalesced(
                "realm_answers_full",
                Line::new(
                    Level::Warn,
                    "realm_answers_full",
                    "one realm's admin pages hold their share of the bytes for answers waiting to be written; answering its new admin page loads 503",
                ),
            );
        }
        if realm_fits && !admin_fits {
            self.shares.log.emit_coalesced(
                "admin_answers_full",
                Line::new(
                    Level::Warn,
                    "admin_answers_full",
                    "the admin pages of all realms hold their share of the bytes for answers waiting to be written; answering new admin page loads 503",
                ),
            );
        }
        if other_realm
            || !realm_fits
            || !admin_fits
            || !self.shares.bytes_allow(&table, held.keys())
        {
            drop(table);
            // Its hold gives back what it counted; the slot lock is held, the table's is not.
            *slot = None;
            return Err(AnswerBytesFull);
        }
        let had = held.bytes;
        table.recount(held.keys(), held.realm.as_ref(), had, 0);
        held.realm = Some(realm);
        let total = had.saturating_add(n);
        table.recount(held.keys(), Some(&realm), 0, total);
        held.bytes = total;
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
            realms: HashMap::new(),
            reserved: 0,
            bytes: 0,
        }),
        limits,
        log,
    });
    from_fn_with_state(shares, middleware)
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
    let source = Source::of(ip);
    let bodiless = body.is_end_stream();
    let key = key_for(&parts, bodiless, source);
    let after_body = (!bodiless && is_back_channel(&parts)).then_some(Key::Ordinary(source));
    let Some(held) = shares.take(key).await else {
        return busy(&head);
    };
    let ticket = ShareTicket {
        slot: Arc::new(Mutex::new(Some(held))),
        shares: Arc::clone(&shares),
        after_body,
    };
    parts.extensions.insert(ticket.clone());
    let (mut resp, queue_full) = QueueSource::of(ip)
        .scope_noting(next.run(Request::from_parts(parts, body)))
        .await;
    // A page load its realm's store queue had no place for gets the busy page too.
    if queue_full && resp.status() == StatusCode::SERVICE_UNAVAILABLE && is_page_load(&head) {
        resp = busy(&head);
    }
    // Taken out of the slot, so a copy of the ticket left anywhere keeps nothing.
    let held = ticket.slot().take();
    match held {
        Some(held) => paced::count_answer(&shares, &head, held, resp).await,
        // The handler moved the request to a client share that had no place for it, or found
        // the answer bytes taken.
        None => busy(&head),
    }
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
    head.method.clone_from(&parts.method);
    head.uri.clone_from(&parts.uri);
    head.headers.clone_from(&parts.headers);
    if let Some(nonce) = parts.extensions.get::<crate::mw::headers::CspNonce>() {
        head.extensions.insert(nonce.clone());
    }
    head
}

#[cfg(test)]
#[path = "source_share_tests.rs"]
mod tests;

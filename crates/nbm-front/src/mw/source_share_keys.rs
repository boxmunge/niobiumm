//! What a request's share is held under: its source, the IPv6 `/48` that source belongs to,
//! and the kind of request; and the limits of each.
use crate::http::serve::{MAX_RESPONSE, RESPONSE_BYTES};
use axum::http::request::Parts;
use axum::http::Method;
use nbm_types::{ClientId, RealmId};
use std::cell::Cell;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The most requests with a body one source has in front at once.
pub const BODY_SHARE: usize = 8;
/// The most requests with a body of one source waiting for its share.
pub const BODY_QUEUE: usize = 8;
/// The most ordinary requests one source has in front at once.
pub const SOURCE_SHARE: usize = 16;
/// The most ordinary requests of one source waiting for its share; more are refused at once.
pub const SOURCE_QUEUE: usize = 16;
/// The most light requests one source has in front at once: the store queue places a source
/// gets beside another holding its own few (`SHARED_UNTIL` less `SOURCE_PLACES`, 12), so a
/// burst waits here, up to [`SOURCE_WAIT`], rather than at its realm's store queue.
pub const LIGHT_SHARE: usize = crate::cache::store::MAX_WAITERS * 3 / 8;
/// The most light requests of one source waiting for its share: with [`LIGHT_SHARE`], 128.
pub const LIGHT_QUEUE: usize = 116;
/// The most requests with a body one IPv6 `/48` has in front at once, all its sources
/// together.
pub const WIDE_BODY_SHARE: usize = 16;
/// The most requests with a body of one IPv6 `/48` waiting, at either of their shares.
pub const WIDE_BODY_QUEUE: usize = 16;
/// The most ordinary requests one IPv6 `/48` has in front at once.
pub const WIDE_SOURCE_SHARE: usize = 32;
/// The most ordinary requests of one IPv6 `/48` waiting, at either of their shares.
pub const WIDE_SOURCE_QUEUE: usize = 28;
/// The most light requests one IPv6 `/48` has in front at once: one store queue source, so
/// one source's [`LIGHT_SHARE`].
pub const WIDE_LIGHT_SHARE: usize = LIGHT_SHARE;
/// The most light requests of one IPv6 `/48` waiting, at either of their shares: with
/// [`WIDE_LIGHT_SHARE`], 100: a page of 100 gated assets.
pub const WIDE_LIGHT_QUEUE: usize = 88;
/// The most authenticated back-channel requests one app client has in front at once.
pub const CLIENT_SHARE: usize = 32;
/// The most authenticated back-channel requests of one app client waiting for its share.
pub const CLIENT_QUEUE: usize = 32;
/// How long a request waits for its share before it gets `503`.
pub const SOURCE_WAIT: Duration = Duration::from_secs(2);
/// The answer bytes one share may have waiting to be written before its new requests are
/// refused, a quarter of [`RESPONSE_BYTES`].
pub const SOURCE_RESPONSE_BYTES: usize = RESPONSE_BYTES / 4;
/// The answer bytes one IPv6 `/48`'s shares may have waiting to be written before its new
/// requests are refused.
pub const WIDE_RESPONSE_BYTES: usize = RESPONSE_BYTES / 2;
/// The bytes one realm's largest answers (its admin pages) may hold, reserved or waiting to be
/// written, all sources together: one largest answer, so a realm's page is reserved only once
/// its earlier ones are written, and two realms always leave room for a third's. A page that
/// would take them past this is refused.
pub const REALM_RESPONSE_BYTES: usize = MAX_RESPONSE;
/// The bytes the largest answers of every realm together may hold, reserved or waiting to be
/// written: three quarters of [`RESPONSE_BYTES`], so the rest is only ever taken by requests
/// that reserve nothing, and two realms' caps leave room for a third realm's page.
pub const ADMIN_RESPONSE_BYTES: usize = RESPONSE_BYTES / 4 * 3;
const _: () = assert!(
    3 * REALM_RESPONSE_BYTES <= ADMIN_RESPONSE_BYTES && ADMIN_RESPONSE_BYTES < RESPONSE_BYTES
);

/// Who a request comes from, for its share of a realm's store queue: its IPv4 address or its
/// IPv6 `/48` (one allocation is one source there), or the app client it authenticated as
/// ([`Self::to_client`]). Set by the source-share layer around the rest of the request; work
/// outside a request has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QueueSource(u64);

tokio::task_local! {
    static QUEUE_SOURCE: Cell<QueueSource>;
    /// Set when a realm's store queue refused the request a place.
    static QUEUE_REFUSED: Arc<AtomicBool>;
}

impl QueueSource {
    #[must_use]
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            // Tagged by the top bit, which a `/48` (48 bits) never has.
            IpAddr::V4(a) => Self(u64::from(u32::from(a)) | (1 << 63)),
            IpAddr::V6(a) => Self(u64::try_from(u128::from(a) >> 80).unwrap_or(0)),
        }
    }

    /// Runs `f` as a request from this source.
    pub async fn scope<F: std::future::Future>(self, f: F) -> F::Output {
        QUEUE_SOURCE.scope(Cell::new(self), f).await
    }

    /// Makes the request running (if any) a source of its own, app client `client` of `realm`:
    /// called once the client has authenticated, so its store places no longer count against
    /// its address's.
    pub(super) fn to_client(realm: &RealmId, client: &ClientId) {
        let mut h = std::hash::DefaultHasher::new();
        (realm, client).hash(&mut h);
        // Tagged by bit 62, which neither an IPv4 source (bit 63) nor a `/48` (48 bits) has.
        let me = Self((h.finish() >> 2) | (1 << 62));
        let _ = QUEUE_SOURCE.try_with(|s| s.set(me));
    }

    /// [`Self::scope`], and whether a realm's store queue refused `f` a place
    /// ([`Self::note_refused`]).
    pub async fn scope_noting<F: std::future::Future>(self, f: F) -> (F::Output, bool) {
        let refused = Arc::new(AtomicBool::new(false));
        let out = QUEUE_REFUSED
            .scope(Arc::clone(&refused), self.scope(f))
            .await;
        (out, refused.load(Ordering::Relaxed))
    }

    /// Notes, for the request running (if any), that a realm's store queue refused it a place.
    pub fn note_refused() {
        // Outside a request (or in a task spawned for one) there is nobody to tell.
        let _ = QUEUE_REFUSED.try_with(|r| r.store(true, Ordering::Relaxed));
    }

    /// Runs `f` as a request from `source`, or as work outside a request with `None`: how a
    /// task spawned for a request keeps the request's source.
    pub async fn scope_opt<F: std::future::Future>(source: Option<Self>, f: F) -> F::Output {
        match source {
            Some(s) => s.scope(f).await,
            None => f.await,
        }
    }

    /// The current request's source; `None` outside a request.
    #[must_use]
    pub fn current() -> Option<Self> {
        QUEUE_SOURCE.try_with(Cell::get).ok()
    }
}

/// A source: an IPv4 address or an IPv6 `/56` prefix; or, for the limits that add up every
/// source of one allocation, an IPv6 `/48` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Source {
    V4(u32),
    V6(u64),
    V6Wide(u64),
}

impl Source {
    pub(super) fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(u32::from(a)),
            // The top 56 bits, in a u64 so the shift cannot truncate them.
            IpAddr::V6(a) => Self::V6(u64::try_from(u128::from(a) >> 72).unwrap_or(0)),
        }
    }

    /// The `/48` an IPv6 `/56` belongs to; `None` for an IPv4 address, which is one source.
    fn wide(self) -> Option<Self> {
        match self {
            Self::V6(p) => Some(Self::V6Wide(p >> 8)),
            Self::V4(_) | Self::V6Wide(_) => None,
        }
    }

    fn is_wide(self) -> bool {
        matches!(self, Self::V6Wide(_))
    }
}

/// What a share is held under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Key {
    Ordinary(Source),
    Light(Source),
    Body(Source),
    Client(RealmId, ClientId),
}

impl Key {
    /// The `/48` share a request held under this key also holds, for an IPv6 source.
    pub(super) fn wide(&self) -> Option<Self> {
        match *self {
            Self::Ordinary(s) => s.wide().map(Self::Ordinary),
            Self::Light(s) => s.wide().map(Self::Light),
            Self::Body(s) => s.wide().map(Self::Body),
            Self::Client(..) => None,
        }
    }

    fn is_wide(&self) -> bool {
        match self {
            Self::Ordinary(s) | Self::Light(s) | Self::Body(s) => s.is_wide(),
            Self::Client(..) => false,
        }
    }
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
    pub wide_ordinary: Places,
    pub wide_light: Places,
    pub wide_body: Places,
    pub wait: Duration,
    pub response_bytes: usize,
    pub source_bytes: usize,
    pub wide_bytes: usize,
    pub realm_bytes: usize,
    pub admin_bytes: usize,
    pub max_response: usize,
}

const fn places(share: usize, queue: usize) -> Places {
    Places { share, queue }
}

impl ShareLimits {
    pub(crate) const PRODUCTION: Self = Self {
        ordinary: places(SOURCE_SHARE, SOURCE_QUEUE),
        light: places(LIGHT_SHARE, LIGHT_QUEUE),
        body: places(BODY_SHARE, BODY_QUEUE),
        client: places(CLIENT_SHARE, CLIENT_QUEUE),
        wide_ordinary: places(WIDE_SOURCE_SHARE, WIDE_SOURCE_QUEUE),
        wide_light: places(WIDE_LIGHT_SHARE, WIDE_LIGHT_QUEUE),
        wide_body: places(WIDE_BODY_SHARE, WIDE_BODY_QUEUE),
        wait: SOURCE_WAIT,
        response_bytes: RESPONSE_BYTES,
        source_bytes: SOURCE_RESPONSE_BYTES,
        wide_bytes: WIDE_RESPONSE_BYTES,
        realm_bytes: REALM_RESPONSE_BYTES,
        admin_bytes: ADMIN_RESPONSE_BYTES,
        max_response: MAX_RESPONSE,
    };

    pub(super) fn places(&self, key: &Key) -> Places {
        match key {
            Key::Ordinary(s) if s.is_wide() => self.wide_ordinary,
            Key::Light(s) if s.is_wide() => self.wide_light,
            Key::Body(s) if s.is_wide() => self.wide_body,
            Key::Ordinary(_) => self.ordinary,
            Key::Light(_) => self.light,
            Key::Body(_) => self.body,
            Key::Client(..) => self.client,
        }
    }

    /// The answer bytes `key`'s share may have waiting before its new requests are refused.
    pub(super) fn bytes_cap(&self, key: &Key) -> usize {
        if key.is_wide() {
            self.wide_bytes
        } else {
            self.source_bytes
        }
    }
}

/// A `GET` front answers in about a millisecond with a small answer: the gate check, and a
/// realm's discovery document and JWKS.
pub(super) fn is_light(parts: &Parts) -> bool {
    if parts.method != Method::GET {
        return false;
    }
    let path = parts.uri.path();
    path == "/gate/check"
        || realm_tail(path)
            .is_some_and(|tail| matches!(tail, "jwks" | ".well-known/openid-configuration"))
}

/// An app's back-channel `POST` (`/token`, `/revoke`, `/enrol`, `/userinfo`): it holds its
/// source's body share only while its body is read, then its ordinary share until its client
/// authenticates.
pub(super) fn is_back_channel(parts: &Parts) -> bool {
    parts.method == Method::POST
        && realm_tail(parts.uri.path())
            .is_some_and(|tail| matches!(tail, "token" | "revoke" | "enrol" | "userinfo"))
}

/// What follows `/r/{realm}/` in `path`.
fn realm_tail(path: &str) -> Option<&str> {
    path.strip_prefix("/r/")
        .and_then(|rest| rest.split_once('/'))
        .map(|(_, tail)| tail)
}

/// The share a request is held under: a request with a body still to be read is held under
/// its source's body share whatever its route, so a light place is only ever held by a `GET`
/// with no body.
pub(super) fn key_for(parts: &Parts, bodiless: bool, source: Source) -> Key {
    if !bodiless {
        Key::Body(source)
    } else if is_light(parts) {
        Key::Light(source)
    } else {
        Key::Ordinary(source)
    }
}

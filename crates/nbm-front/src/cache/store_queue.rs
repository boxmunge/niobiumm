//! A realm's store queue: the places to hold or wait for its one connection, shared out
//! between sources ([`QueueSource`]: an IPv4 address or an IPv6 `/48`).
//!
//! A source holding none takes any free place. Its further places leave [`KEEP_FREE`] places
//! for sources that hold none, and past [`SOURCE_PLACES`], with other sources in the queue,
//! it takes one only while fewer than [`SHARED_UNTIL`] are held. So every client behind one
//! address (a shared NAT, or a CDN in front without a trusted proxy) uses most of the queue
//! when nobody else needs it, and a newcomer finds a place however many sources hold their
//! share, unless [`KEEP_FREE`] newcomers hold the rest. A request that finds no place waits
//! [`PLACE_WAIT`] at most (within its deadline) for one to be given back. An app client that
//! authenticated is a source of its own. Work outside a request (no source) meets only the
//! queue's own size.
use crate::mw::source_share::QueueSource;
use crate::rate::lock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};

/// The most requests that may hold or wait for one realm's connection at once. A quarter of
/// front's in-flight cap; with the [`KEEP_FREE`] requests that may wait [`PLACE_WAIT`] for a
/// place, a busy realm holds at most 40 of the 128 request places, two at most 80.
pub const MAX_WAITERS: usize = crate::http::serve::MAX_IN_FLIGHT / 4;
/// The places a source may always take while one is free.
pub const SOURCE_PLACES: usize = MAX_WAITERS / 8;
/// The places only a source that holds none may take.
pub const KEEP_FREE: usize = MAX_WAITERS / 4;
/// With other sources in the queue, a source past [`SOURCE_PLACES`] takes a place only while
/// fewer than this many are held.
pub const SHARED_UNTIL: usize = MAX_WAITERS / 2;
const _: () = assert!(0 < SOURCE_PLACES && SOURCE_PLACES < KEEP_FREE && KEEP_FREE < SHARED_UNTIL);
/// The longest a request waits for a place when none is free.
pub const PLACE_WAIT: Duration = Duration::from_millis(50);

#[derive(Default)]
struct Held {
    all: usize,
    by: HashMap<QueueSource, usize>,
}

/// The places held, a wake-up for requests waiting for one to be given back, and the
/// [`KEEP_FREE`] permits to wait at all: so a busy realm holds at most [`MAX_WAITERS`] +
/// [`KEEP_FREE`] of front's request places.
struct Places {
    held: Mutex<Held>,
    freed: Notify,
    waiters: Semaphore,
}

/// Why [`Queue::take`] found no place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Full {
    /// Every place is held.
    Realm,
    /// The source holds its share while others need the rest.
    Source,
}

pub(super) struct Queue(Arc<Places>);

/// A place in the queue, given back when dropped.
pub(super) struct Place {
    places: Arc<Places>,
    source: Option<QueueSource>,
}

impl Queue {
    pub(super) fn new() -> Self {
        let waiters = Semaphore::const_new(KEEP_FREE);
        Self(Arc::new(Places {
            held: Mutex::default(),
            freed: Notify::new(),
            waiters,
        }))
    }

    pub(super) fn take(&self, source: Option<QueueSource>) -> Result<Place, Full> {
        let mut h = lock(&self.0.held);
        if h.all >= MAX_WAITERS {
            return Err(Full::Realm);
        }
        if let Some(s) = source {
            let mine = h.by.get(&s).copied().unwrap_or(0);
            let open_until = match mine {
                0 => MAX_WAITERS,
                m if m >= SOURCE_PLACES && h.all != m => SHARED_UNTIL,
                _ => MAX_WAITERS.saturating_sub(KEEP_FREE),
            };
            if h.all >= open_until {
                return Err(Full::Source);
            }
            h.by.insert(s, mine.saturating_add(1));
        }
        h.all = h.all.saturating_add(1);
        Ok(Place {
            places: Arc::clone(&self.0),
            source,
        })
    }

    /// [`Self::take`], waiting up to [`PLACE_WAIT`] (within the request's deadline) for a place
    /// to be given back while none is free.
    pub(super) async fn take_within(&self, source: Option<QueueSource>) -> Result<Place, Full> {
        // Only a request that found no place waits, holding one of the permits to wait.
        let first = self.take(source);
        if first.is_ok() {
            return first;
        }
        let Ok(_waiting) = self.0.waiters.try_acquire() else {
            return first;
        };
        let freed = async {
            loop {
                // Listening before trying, so a place given back in between is not missed.
                let mut freed = std::pin::pin!(self.0.freed.notified());
                freed.as_mut().enable();
                if let Ok(place) = self.take(source) {
                    return place;
                }
                freed.await;
            }
        };
        let wait = crate::deadline::bounded(PLACE_WAIT);
        let waited = tokio::time::timeout(wait, freed).await;
        waited.map_or_else(|_| self.take(source), Ok)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut h = lock(&self.places.held);
        h.all = h.all.saturating_sub(1);
        if let Some(s) = self.source {
            match h.by.get(&s).copied() {
                Some(n) if n > 1 => {
                    h.by.insert(s, n.saturating_sub(1));
                }
                _ => {
                    h.by.remove(&s);
                }
            }
        }
        drop(h);
        self.places.freed.notify_waiters();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn src(n: u8) -> Option<QueueSource> {
        Some(QueueSource::of(std::net::IpAddr::from([192, 0, 2, n])))
    }

    fn take_all(q: &Queue, s: Option<QueueSource>) -> Vec<Place> {
        std::iter::from_fn(|| q.take(s).ok()).collect()
    }

    #[test]
    fn a_source_alone_uses_most_of_the_queue_and_leaves_room_for_others() {
        let q = Queue::new();
        let a = take_all(&q, src(1));
        assert_eq!(a.len(), MAX_WAITERS - KEEP_FREE);
        assert_eq!(q.take(src(1)).err(), Some(Full::Source));
        // A newcomer finds a place among those kept for sources that hold none.
        let b = take_all(&q, src(2));
        assert_eq!(b.len(), 1);
        assert_eq!(q.take(src(2)).err(), Some(Full::Source));
        // Places given back are taken again.
        drop(a);
        assert_eq!(take_all(&q, src(1)).len(), SHARED_UNTIL - b.len());
    }

    #[test]
    fn sources_holding_their_share_leave_places_for_newcomers() {
        let q = Queue::new();
        let mut held = Vec::new();
        for n in 1..=8 {
            held.extend((0..SOURCE_PLACES).filter_map(|_| q.take(src(n)).ok()));
        }
        // Past the kept places only a source that holds none is let in, one place each.
        assert_eq!(held.len(), MAX_WAITERS - KEEP_FREE + 2);
        assert_eq!(q.take(src(1)).err(), Some(Full::Source));
        for n in 9..15 {
            held.push(q.take(src(n)).unwrap());
            assert!(q.take(src(n)).is_err());
        }
        assert_eq!(q.take(src(15)).err(), Some(Full::Realm));
    }

    #[tokio::test]
    async fn at_most_keep_free_requests_wait_for_a_place_at_once() {
        let q = Queue::new();
        let _held = take_all(&q, None);
        let waiting: Vec<_> = std::iter::from_fn(|| q.0.waiters.try_acquire().ok()).collect();
        assert_eq!(waiting.len(), KEEP_FREE);
        // The next request is refused without waiting.
        let started = std::time::Instant::now();
        assert_eq!(q.take_within(src(1)).await.err(), Some(Full::Realm));
        assert!(started.elapsed() < PLACE_WAIT);
        // Waiters that leave make room for others to wait.
        drop(waiting);
        assert_eq!(q.0.waiters.available_permits(), KEEP_FREE);
    }

    #[tokio::test]
    async fn a_request_finding_no_place_waits_briefly_for_one() {
        let q = Queue::new();
        let mut held = take_all(&q, None);
        // Nothing given back: refused once the wait is over.
        let started = std::time::Instant::now();
        assert_eq!(q.take_within(src(1)).await.err(), Some(Full::Realm));
        assert!(started.elapsed() >= PLACE_WAIT);
        // A place given back during the wait is taken.
        let give_back = async {
            tokio::time::sleep(PLACE_WAIT / 5).await;
            held.pop();
        };
        let (got, ()) = tokio::join!(q.take_within(src(1)), give_back);
        assert!(got.is_ok());
        // A free place is taken at once.
        drop(got);
        let started = std::time::Instant::now();
        assert!(q.take_within(src(2)).await.is_ok());
        assert!(started.elapsed() < PLACE_WAIT);
    }

    #[test]
    fn a_request_that_finds_a_place_takes_no_permit_to_wait() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let q = Queue::new();
        let (stop, least) = (AtomicBool::new(false), AtomicUsize::new(KEEP_FREE));
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    least.fetch_min(q.0.waiters.available_permits(), Ordering::Relaxed);
                }
            });
            for _ in 0..200_000 {
                assert!(rt.block_on(q.take_within(src(1))).is_ok());
            }
            stop.store(true, Ordering::Relaxed);
        });
        // Requests without a place keep every permit to wait for one.
        assert_eq!(least.load(Ordering::Relaxed), KEEP_FREE);
    }

    #[test]
    fn with_others_waiting_a_source_past_its_share_stops_at_half_the_queue() {
        let q = Queue::new();
        let mut held = take_all(&q, src(2));
        held.truncate(SOURCE_PLACES);
        let a = take_all(&q, src(1));
        assert_eq!(a.len(), SHARED_UNTIL - SOURCE_PLACES);
        // Every further source still gets its share while places are free.
        let mut others = 0;
        for n in 3..=u8::MAX {
            let got = take_all(&q, src(n));
            assert!(got.len() <= SOURCE_PLACES);
            others += got.len();
            held.extend(got);
        }
        assert_eq!(SHARED_UNTIL + others, MAX_WAITERS);
        assert_eq!(q.take(src(9)).err(), Some(Full::Realm));
    }

    #[test]
    fn a_source_light_share_fits_beside_another_source_holding_its_places() {
        use crate::mw::source_share::{LIGHT_SHARE, WIDE_LIGHT_SHARE};
        assert_eq!(LIGHT_SHARE + SOURCE_PLACES, SHARED_UNTIL);
        // A `/48` is one source here.
        assert_eq!(WIDE_LIGHT_SHARE, LIGHT_SHARE);
    }

    #[test]
    fn work_outside_a_request_meets_only_the_queue_size() {
        let q = Queue::new();
        let held = take_all(&q, None);
        assert_eq!(held.len(), MAX_WAITERS);
        assert_eq!(q.take(src(1)).err(), Some(Full::Realm));
        drop(held);
        assert!(q.take(src(1)).is_ok());
    }
}

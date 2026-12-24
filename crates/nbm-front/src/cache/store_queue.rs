//! A realm's store queue: the places to hold or wait for its one connection, shared out
//! between sources ([`QueueSource`]: an IPv4 address or an IPv6 `/48`).
//!
//! A source holding fewer than [`SOURCE_PLACES`] takes any free place. Past that it takes
//! one only while the queue stays open to others: while it is the only source in the queue,
//! until [`KEEP_FREE`] places are left; with other sources in it, while fewer than
//! [`SHARED_UNTIL`] are held. So every client behind one address (a shared NAT, or a CDN in
//! front without a trusted proxy) uses most of the queue when nobody else needs it, and a
//! newcomer always finds a place free unless several sources each hold their share. Work
//! outside a request (no source) meets only the queue's own size.
use crate::mw::source_share::QueueSource;
use crate::rate::lock;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The most requests that may hold or wait for one realm's connection at once. A quarter of
/// front's in-flight cap, so two busy realms hold at most half of the request places.
pub const MAX_WAITERS: usize = crate::http::serve::MAX_IN_FLIGHT / 4;
/// The places a source may always take while one is free.
pub const SOURCE_PLACES: usize = MAX_WAITERS / 8;
/// The places a source alone in the queue leaves free for others.
pub const KEEP_FREE: usize = MAX_WAITERS / 4;
/// With other sources in the queue, a source past [`SOURCE_PLACES`] takes a place only while
/// fewer than this many are held.
pub const SHARED_UNTIL: usize = MAX_WAITERS / 2;
const _: () = assert!(0 < SOURCE_PLACES && SOURCE_PLACES < KEEP_FREE && KEEP_FREE < SHARED_UNTIL);

#[derive(Default)]
struct Held {
    all: usize,
    by: HashMap<QueueSource, usize>,
}

/// Why [`Queue::take`] found no place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Full {
    /// Every place is held.
    Realm,
    /// The source holds its share while others need the rest.
    Source,
}

pub(super) struct Queue(Arc<Mutex<Held>>);

/// A place in the queue, given back when dropped.
pub(super) struct Place {
    held: Arc<Mutex<Held>>,
    source: Option<QueueSource>,
}

impl Queue {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(Held::default())))
    }

    pub(super) fn take(&self, source: Option<QueueSource>) -> Result<Place, Full> {
        let mut h = lock(&self.0);
        if h.all >= MAX_WAITERS {
            return Err(Full::Realm);
        }
        if let Some(s) = source {
            let mine = h.by.get(&s).copied().unwrap_or(0);
            if mine >= SOURCE_PLACES {
                let open_until = if h.all == mine {
                    MAX_WAITERS.saturating_sub(KEEP_FREE)
                } else {
                    SHARED_UNTIL
                };
                if h.all >= open_until {
                    return Err(Full::Source);
                }
            }
            h.by.insert(s, mine.saturating_add(1));
        }
        h.all = h.all.saturating_add(1);
        Ok(Place {
            held: Arc::clone(&self.0),
            source,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut h = lock(&self.held);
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
        // A newcomer finds its places.
        let b = take_all(&q, src(2));
        assert_eq!(b.len(), SOURCE_PLACES);
        assert_eq!(q.take(src(2)).err(), Some(Full::Source));
        // Places given back are taken again.
        drop(a);
        assert_eq!(take_all(&q, src(1)).len(), SHARED_UNTIL - SOURCE_PLACES);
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
    fn work_outside_a_request_meets_only_the_queue_size() {
        let q = Queue::new();
        let held = take_all(&q, None);
        assert_eq!(held.len(), MAX_WAITERS);
        assert_eq!(q.take(src(1)).err(), Some(Full::Realm));
        drop(held);
        assert!(q.take(src(1)).is_ok());
    }
}

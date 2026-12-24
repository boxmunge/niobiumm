//! An answer handed to the connection in pieces, counted for only as long as front holds it.
use super::{wiring_bug, Held, Shares, CHUNK};
use crate::log::{Level, Line, Logger};
use crate::rate::lock;
use axum::body::{Body, Bytes, HttpBody};
use axum::http::request::Parts;
use axum::response::Response;
use hyper::body::Frame;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// The least an answer's buffer must have given to the connection before what is left is
/// copied out, so the rest of the buffer is freed and stops counting. Answers smaller than
/// twice this are never copied again.
pub(super) const COMPACT_AFTER: usize = 8 * CHUNK;

/// How long an answer larger than one piece, or one counted against a realm's admin pages,
/// may wait for the connection to take its next piece. Past it the answer is let go: its bytes
/// and place stop counting and the connection is ended.
pub(super) const WRITE_IDLE: Duration = Duration::from_secs(15);

/// Hands `resp` on with its bytes counted until the connection has taken them, keeping the
/// request's place (`held`) until then too.
pub(super) async fn count_answer(
    shares: &Shares,
    head: &Parts,
    mut held: Held,
    resp: Response,
) -> Response {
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
    let watched = held.realm.is_some() || whole.len() > CHUNK;
    let done = Arc::new(Notify::new());
    let paced = Paced(Arc::new(Mutex::new(Left {
        backing: whole.len(),
        rest: whole,
        held: Some(held),
        taken: Instant::now(),
        stalled: false,
        done: Arc::clone(&done),
    })));
    if watched {
        watch(Arc::downgrade(&paced.0), done, shares.log.clone());
    }
    Response::from_parts(parts, Body::new(paced))
}

/// Lets an answer go once its connection has taken no piece for [`WRITE_IDLE`]. Ends as soon
/// as the answer is done or dropped (`done`).
fn watch(left: Weak<Mutex<Left>>, done: Arc<Notify>, log: Logger) {
    tokio::spawn(async move {
        loop {
            let Some(wait) = left.upgrade().and_then(|l| {
                let g = lock(&l);
                g.held
                    .is_some()
                    .then(|| WRITE_IDLE.saturating_sub(g.taken.elapsed()))
            }) else {
                return;
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = done.notified() => return,
            }
            let Some(l) = left.upgrade() else { return };
            let mut g = lock(&l);
            if g.held.is_none() {
                return;
            }
            if g.taken.elapsed() < WRITE_IDLE {
                continue;
            }
            g.stalled = true;
            g.rest = Bytes::new();
            g.backing = 0;
            let held = g.held.take();
            drop(g);
            drop(held);
            log.emit_coalesced(
                "answer_write_stalled",
                Line::new(
                    Level::Warn,
                    "answer_write_stalled",
                    format!(
                        "a connection took no part of its answer for {}s; the answer was let go and the connection ended",
                        WRITE_IDLE.as_secs()
                    ),
                ),
            );
            return;
        }
    });
}

/// An answer handed out in pieces of at most [`CHUNK`]. What is counted is the buffer front
/// still holds (`backing`): once at least [`COMPACT_AFTER`] and half of it has been handed
/// out, the rest is copied to a buffer of its own and the count shrinks to it, so bytes the
/// connection has taken stop counting. The place and bytes are let go once the last piece
/// has been taken, when the connection drops the answer, or when [`watch`] finds it stalled.
pub(super) struct Paced(Arc<Mutex<Left>>);

/// What a [`Paced`] answer still holds.
struct Left {
    rest: Bytes,
    backing: usize,
    held: Option<Held>,
    /// When the connection last took a piece (or the answer was built).
    taken: Instant,
    /// Let go by [`watch`]: the next poll ends the connection.
    stalled: bool,
    /// Told when the answer is done or dropped, which ends its [`watch`].
    done: Arc<Notify>,
}

impl Drop for Left {
    fn drop(&mut self) {
        self.done.notify_one();
    }
}

impl Left {
    fn compact(&mut self) {
        let given = self.backing.saturating_sub(self.rest.len());
        if self.rest.is_empty() || given < COMPACT_AFTER || self.rest.len() > given {
            return;
        }
        let kept = Bytes::copy_from_slice(&self.rest);
        self.rest = kept;
        self.backing = self.rest.len();
        if let Some(held) = self.held.as_mut() {
            held.count_bytes(self.backing);
        }
    }
}

impl HttpBody for Paced {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        let mut g = lock(&self.0);
        if g.stalled {
            let why = "the connection stopped taking its answer";
            let e = std::io::Error::new(std::io::ErrorKind::TimedOut, why);
            return Poll::Ready(Some(Err(e)));
        }
        if g.rest.is_empty() {
            let held = g.held.take();
            g.done.notify_one();
            drop(g);
            drop(held);
            return Poll::Ready(None);
        }
        let n = g.rest.len().min(CHUNK);
        // A copy, so the connection's buffer never keeps the whole answer alive.
        let piece = Bytes::copy_from_slice(g.rest.get(..n).unwrap_or_default());
        g.rest = g.rest.slice(n..);
        g.taken = Instant::now();
        g.compact();
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        let g = lock(&self.0);
        g.rest.is_empty() && !g.stalled
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let left = lock(&self.0).rest.len();
        hyper::body::SizeHint::with_exact(u64::try_from(left).unwrap_or(u64::MAX))
    }
}

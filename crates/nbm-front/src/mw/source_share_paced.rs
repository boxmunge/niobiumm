//! An answer handed to the connection in pieces, counted for only as long as front holds it.
use super::{wiring_bug, Held, Shares, CHUNK};
use axum::body::{Body, Bytes, HttpBody};
use axum::http::request::Parts;
use axum::response::Response;
use hyper::body::Frame;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

/// The least an answer's buffer must have given to the connection before what is left is
/// copied out, so the rest of the buffer is freed and stops counting. Answers smaller than
/// twice this are never copied again.
pub(super) const COMPACT_AFTER: usize = 8 * CHUNK;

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
    let paced = Paced {
        backing: whole.len(),
        rest: whole,
        held: Some(held),
    };
    Response::from_parts(parts, Body::new(paced))
}

/// An answer handed out in pieces of at most [`CHUNK`]. What is counted is the buffer front
/// still holds (`backing`): once at least [`COMPACT_AFTER`] and half of it has been handed
/// out, the rest is copied to a buffer of its own and the count shrinks to it, so bytes the
/// connection has taken stop counting. The place and bytes are let go once the last piece
/// has been taken, or when the connection drops the answer.
pub(super) struct Paced {
    rest: Bytes,
    backing: usize,
    held: Option<Held>,
}

impl Paced {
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
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.rest.is_empty() {
            self.held = None;
            return Poll::Ready(None);
        }
        let n = self.rest.len().min(CHUNK);
        // A copy, so the connection's buffer never keeps the whole answer alive.
        let piece = Bytes::copy_from_slice(self.rest.get(..n).unwrap_or_default());
        self.rest = self.rest.slice(n..);
        self.compact();
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(u64::try_from(self.rest.len()).unwrap_or(u64::MAX))
    }
}

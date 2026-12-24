//! A connection's socket with a bound on how long an answer may take to leave: once the peer
//! stops taking bytes as fast as they are written, it must keep up with a minimum pace, and
//! the whole backlog must be gone within a fixed time. Otherwise the connection fails, so its
//! place and buffers come free. A backlog lasts until the answer it started in has been
//! written whole ([`Answering`]), however often the connection's own buffer drains meanwhile.
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::response::Response;
use hyper::body::Frame;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use tower_service::Service;

/// The write bounds; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WritePace {
    /// How long a backlog may last before it must keep up with `min_rate`.
    pub grace: Duration,
    /// After the grace, each byte the peer takes buys `1 / min_rate` seconds more.
    pub min_rate: u64,
    /// The longest a backlog may last at all.
    pub limit: Duration,
}

/// When a backlog that started at `start` and has had `taken` bytes taken from it so far
/// must be gone: as `mw::body_limit`'s deadline for a body arriving, mirrored.
// At most `limit` past a monotonic instant, so the addition cannot overflow.
#[allow(clippy::arithmetic_side_effects)]
fn deadline(pace: WritePace, start: Instant, taken: u64) -> Instant {
    let earned_ms = taken.saturating_mul(1000) / pace.min_rate.max(1);
    let paced = pace.grace.saturating_add(Duration::from_millis(earned_ms));
    start + paced.min(pace.limit)
}

/// Whether a connection has an answer in progress: from the moment its request reaches the
/// service until the answer's body has ended (or been dropped). One per connection.
#[derive(Clone, Default)]
pub(crate) struct Answering(Arc<AtomicBool>);

impl Answering {
    fn set(&self, on: bool) {
        self.0.store(on, Ordering::Release);
    }

    fn get(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// `inner`, whose writes and flushes fail with `TimedOut` once a backlog outlasts its
/// [`deadline`]. A backlog starts when a write or flush has to wait, and ends when a flush
/// completes with no answer in progress: so it covers the whole of the answer it started in.
pub(crate) struct WriteStall<S> {
    inner: S,
    pace: WritePace,
    answering: Answering,
    /// The backlog's start and the bytes taken since.
    backlog: Option<(Instant, u64)>,
    clock: Option<Pin<Box<Sleep>>>,
}

impl<S> WriteStall<S> {
    pub(crate) fn new(inner: S, pace: WritePace, answering: Answering) -> Self {
        Self {
            inner,
            pace,
            answering,
            backlog: None,
            clock: None,
        }
    }

    /// Counts what a write took; on `Pending`, opens the backlog if needed and checks its
    /// deadline.
    fn wrote(
        &mut self,
        cx: &mut Context<'_>,
        r: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let (Poll::Ready(Ok(n)), Some((_, taken))) = (&r, self.backlog.as_mut()) {
            *taken = taken.saturating_add(u64::try_from(*n).unwrap_or(u64::MAX));
        }
        self.check(cx, r)
    }

    /// A completed flush ends the backlog once no answer is in progress.
    fn flushed(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<()>>) -> Poll<io::Result<()>> {
        if r.is_ready() && !self.answering.get() {
            self.backlog = None;
            self.clock = None;
        }
        self.check(cx, r)
    }

    fn check<T>(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if r.is_ready() {
            return r;
        }
        let (start, taken) = *self.backlog.get_or_insert((Instant::now(), 0));
        let due = deadline(self.pace, start, taken);
        let clock = self
            .clock
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
        if clock.deadline() != due {
            clock.as_mut().reset(due);
        }
        if clock.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer is not taking the answer fast enough",
            )));
        }
        Poll::Pending
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteStall<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteStall<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(cx, r)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(cx, r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        self.flushed(cx, r)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.flushed(cx, r)
    }
}

/// `app` for one connection, marking [`Answering`] from each request until its answer's body
/// is done.
#[derive(Clone)]
pub(crate) struct MarkAnswers<S> {
    pub(crate) app: S,
    pub(crate) answering: Answering,
}

impl<S, B> Service<Request<B>> for MarkAnswers<S>
where
    S: Service<Request<B>, Response = Response, Error = Infallible>,
    S::Future: Unpin,
{
    type Response = Response<Marked>;
    type Error = Infallible;
    type Future = MarkedFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.app.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        self.answering.set(true);
        MarkedFuture {
            inner: self.app.call(req),
            answering: self.answering.clone(),
        }
    }
}

/// The answer to come, marked once it is here.
pub(crate) struct MarkedFuture<F> {
    inner: F,
    answering: Answering,
}

impl<F: Future<Output = Result<Response, Infallible>> + Unpin> Future for MarkedFuture<F> {
    type Output = Result<Response<Marked>, Infallible>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let answering = self.answering.clone();
        Pin::new(&mut self.inner).poll(cx).map(|r| {
            r.map(|resp| {
                resp.map(|inner| Marked {
                    inner,
                    answering: Some(answering),
                })
            })
        })
    }
}

/// An answer's body that clears [`Answering`] when it ends or is dropped.
pub(crate) struct Marked {
    inner: Body,
    answering: Option<Answering>,
}

impl Marked {
    fn done(&mut self) {
        if let Some(a) = self.answering.take() {
            a.set(false);
        }
    }
}

impl Drop for Marked {
    fn drop(&mut self) {
        self.done();
    }
}

impl HttpBody for Marked {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(r, Poll::Ready(None)) {
            self.done();
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

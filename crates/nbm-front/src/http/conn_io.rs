//! A connection's socket with a bound on how long an answer may take to leave: once the peer
//! stops taking bytes as fast as they are written, it must keep up with a minimum pace, and
//! the whole backlog must be gone within a fixed time. Otherwise the connection fails, so its
//! place and buffers come free.
use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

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

/// `inner`, whose writes and flushes fail with `TimedOut` once a backlog outlasts its
/// [`deadline`]. A backlog starts when a write or flush has to wait, and ends when a flush
/// completes.
pub(crate) struct WriteStall<S> {
    inner: S,
    pace: WritePace,
    /// The backlog's start and the bytes taken since.
    backlog: Option<(Instant, u64)>,
    clock: Option<Pin<Box<Sleep>>>,
}

impl<S> WriteStall<S> {
    pub(crate) fn new(inner: S, pace: WritePace) -> Self {
        Self {
            inner,
            pace,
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

    /// A completed flush ends the backlog.
    fn flushed(&mut self, cx: &mut Context<'_>, r: Poll<io::Result<()>>) -> Poll<io::Result<()>> {
        if r.is_ready() {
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

//! The connection loop's bounds, over real sockets with shortened limits.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::http::conn_io::WritePace;
use axum::routing::get;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SHORT: Limits = Limits {
    connections: 2,
    head_timeout: Duration::from_millis(200),
    max_head: 8 * 1024,
    write: WritePace {
        grace: Duration::from_millis(200),
        min_rate: 1024,
        limit: Duration::from_millis(500),
    },
    place_wait: Duration::from_millis(300),
    place_waiters: 2,
    wind_down_batch: 1,
};

/// More than the socket buffers on both ends hold.
const BIG: usize = 32 * 1024 * 1024;

async fn start(limits: Limits) -> (SocketAddr, oneshot::Sender<()>, crate::log::Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .route("/slow", get(std::future::pending::<()>))
        .route("/big", get(|| async { vec![b'a'; BIG] }))
        .route(
            "/pieces",
            get(|| async { axum::body::Body::new(Pieces(BIG)) }),
        );
    let (log, cap) = Logger::capture();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(run(listener, app, log, limits, async move {
        let _ = stopped.await;
    }));
    (addr, stop, cap)
}

/// An answer of `.0` bytes handed over 8 KiB at a time, as front hands over its answers.
struct Pieces(usize);

impl axum::body::HttpBody for Pieces {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let n = self.0.min(8 * 1024);
        self.0 = self.0.saturating_sub(n);
        std::task::Poll::Ready((n > 0).then(|| Ok(hyper::body::Frame::data(vec![b'p'; n].into()))))
    }

    fn is_end_stream(&self) -> bool {
        self.0 == 0
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(u64::try_from(self.0).unwrap())
    }
}

/// Reads until the server closes the connection; `None` if it stays open past `within`.
async fn closed_within(s: &mut TcpStream, within: Duration) -> Option<Vec<u8>> {
    let mut got = Vec::new();
    let read = tokio::time::timeout(within, s.read_to_end(&mut got)).await;
    read.ok().map(|r| {
        r.unwrap();
        got
    })
}

#[tokio::test]
async fn idle_and_slow_head_connections_are_closed() {
    let (addr, _stop, _) = start(SHORT).await;
    let mut idle = TcpStream::connect(addr).await.unwrap();
    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n")
        .await
        .unwrap();
    assert!(closed_within(&mut idle, Duration::from_secs(5))
        .await
        .is_some());
    assert!(closed_within(&mut partial, Duration::from_secs(5))
        .await
        .is_some());
}

#[tokio::test]
async fn kept_alive_connection_is_closed_when_idle() {
    let (addr, _stop, _) = start(SHORT).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let n = s.read(&mut buf).await.unwrap();
    assert!(buf.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
    let rest = closed_within(&mut s, Duration::from_secs(5)).await;
    assert!(rest.is_some(), "an idle kept-alive connection stays open");
}

#[tokio::test]
async fn oversized_head_is_refused_and_logged() {
    let (addr, _stop, cap) = start(SHORT).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let big = format!(
        "GET / HTTP/1.1\r\nHost: a\r\nCookie: x={}\r\n\r\n",
        "a".repeat(16 * 1024)
    );
    // The server may close before reading it all; only its answer matters.
    let _ = s.write_all(big.as_bytes()).await;
    let mut got = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await;
    // The connection ends: with `431`, or reset when unread bytes were left behind.
    match read.expect("the connection stays open") {
        Ok(_) => assert!(
            got.starts_with(b"HTTP/1.1 431"),
            "{:?}",
            String::from_utf8_lossy(&got)
        ),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logged = cap.lines();
    let line = logged.iter().find(|l| l["event"] == "head_too_large");
    assert_eq!(line.expect("a head_too_large line")["status"], 431);
}

async fn get_ok(addr: SocketAddr) -> bool {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await;
    matches!(read, Ok(Ok(n)) if buf.get(..n).unwrap().starts_with(b"HTTP/1.1 200"))
}

async fn send(addr: SocketAddr, path: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
        .await
        .unwrap();
    s
}

#[tokio::test]
async fn busy_connections_over_the_cap_close_a_new_one() {
    let limits = Limits {
        head_timeout: Duration::from_secs(30),
        ..SHORT
    };
    let (addr, _stop, cap) = start(limits).await;
    let _a = send(addr, "/slow").await;
    let _b = send(addr, "/slow").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut over = TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut over, Duration::from_secs(5))
        .await
        .is_some());
    assert!(cap.lines().iter().any(|l| l["event"] == "connections_full"));
    drop(_a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(get_ok(addr).await);
}

#[tokio::test]
async fn idle_connections_give_way_to_a_new_one_at_the_cap() {
    let limits = Limits {
        head_timeout: Duration::from_secs(30),
        ..SHORT
    };
    let (addr, _stop, _) = start(limits).await;
    // One kept alive after its answer, one that has sent nothing yet.
    let mut kept = send(addr, "/").await;
    let mut buf = [0u8; 64];
    let n = kept.read(&mut buf).await.unwrap();
    assert!(buf.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
    let _silent = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(get_ok(addr).await);
}

/// A connection kept alive after one answer.
async fn kept_alive(addr: SocketAddr) -> TcpStream {
    let mut s = send(addr, "/").await;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert!(buf.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
    s
}

#[tokio::test]
async fn only_the_oldest_connections_give_way_at_the_cap() {
    let limits = Limits {
        head_timeout: Duration::from_secs(30),
        ..SHORT
    };
    let (addr, _stop, _) = start(limits).await;
    let mut oldest = kept_alive(addr).await;
    let mut newer = kept_alive(addr).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(get_ok(addr).await);
    assert!(closed_within(&mut oldest, Duration::from_secs(2))
        .await
        .is_some());
    assert!(
        closed_within(&mut newer, Duration::from_millis(300))
            .await
            .is_none(),
        "only the oldest connection was asked to close"
    );
    newer
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = newer.read(&mut buf).await.unwrap();
    assert!(buf.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
}

#[tokio::test]
async fn a_connection_send_buffer_is_capped() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).await.unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    cap_send_buffer(&stream).unwrap();
    let size = socket2::SockRef::from(&stream).send_buffer_size().unwrap();
    // Linux reports twice what was set (its bookkeeping overhead); macOS reports it as set.
    let want = if cfg!(target_os = "linux") {
        2 * SEND_BUFFER
    } else {
        SEND_BUFFER
    };
    assert_eq!(size, want);
}

#[tokio::test]
async fn an_answer_left_unread_frees_its_connection() {
    let limits = Limits {
        connections: 1,
        head_timeout: Duration::from_secs(30),
        place_wait: Duration::from_secs(3),
        ..SHORT
    };
    let (addr, _stop, _) = start(limits).await;
    let _unread = send(addr, "/big").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    assert!(get_ok(addr).await);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn shutdown_stops_accepting() {
    let (addr, stop, _) = start(SHORT).await;
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn an_answer_read_slowly_ends_within_the_write_limit_however_often_buffers_drain() {
    let limits = Limits {
        connections: 1,
        head_timeout: Duration::from_secs(30),
        ..SHORT
    };
    let (addr, _stop, _) = start(limits).await;
    let s = send(addr, "/pieces").await;
    // Drain whatever has arrived every few milliseconds, so no single wait passes the grace
    // and the connection's buffer drains many times over: the answer as a whole is still
    // bounded, and the connection closes before all of it has gone.
    let started = std::time::Instant::now();
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0;
    let closed = 'read: loop {
        tokio::time::sleep(Duration::from_millis(10)).await;
        loop {
            match s.try_read(&mut buf) {
                Ok(0) => break 'read true,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break 'read true,
            }
        }
        if got >= BIG || started.elapsed() > Duration::from_secs(10) {
            break false;
        }
    };
    assert!(closed, "still open after {got} bytes");
    assert!(got < BIG);
}

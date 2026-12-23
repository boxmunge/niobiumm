//! The connection loop's bounds, over real sockets with shortened limits.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use axum::routing::get;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const SHORT: Limits = Limits {
    connections: 2,
    head_timeout: Duration::from_millis(200),
    max_head: 8 * 1024,
};

async fn start(limits: Limits) -> (SocketAddr, oneshot::Sender<()>, crate::log::Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/", get(|| async { "ok" }));
    let (log, cap) = Logger::capture();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(run(listener, app, log, limits, async move {
        let _ = stopped.await;
    }));
    (addr, stop, cap)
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
async fn oversized_head_is_refused() {
    let (addr, _stop, _) = start(SHORT).await;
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
}

#[tokio::test]
async fn connections_over_the_cap_are_closed_at_once() {
    let limits = Limits {
        head_timeout: Duration::from_secs(30),
        ..SHORT
    };
    let (addr, _stop, cap) = start(limits).await;
    let _a = TcpStream::connect(addr).await.unwrap();
    let _b = TcpStream::connect(addr).await.unwrap();
    // Let the loop accept both before the third arrives.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut over = TcpStream::connect(addr).await.unwrap();
    assert!(closed_within(&mut over, Duration::from_secs(5))
        .await
        .is_some());
    assert!(cap.lines().iter().any(|l| l["event"] == "connections_full"));
    drop(_a);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut again = TcpStream::connect(addr).await.unwrap();
    again
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = again.read(&mut buf).await.unwrap();
    assert!(buf.get(..n).unwrap().starts_with(b"HTTP/1.1 200"));
}

#[tokio::test]
async fn shutdown_stops_accepting() {
    let (addr, stop, _) = start(SHORT).await;
    stop.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(addr).await.is_err());
}

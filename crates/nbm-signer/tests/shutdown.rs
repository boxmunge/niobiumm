//! The signer's stop: it stops accepting, closes connections waiting for a request, and
//! returns promptly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::Duration;

use nbm_signer::{Server, SignerConfig};
use nbm_types::SystemClock;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[tokio::test]
async fn shutdown_closes_waiting_connections_and_stops_accepting() {
    let root = tempfile::tempdir().unwrap();
    let meta = std::fs::metadata(root.path()).unwrap();
    let cfg = SignerConfig {
        root: root.path().to_path_buf(),
        front_uid: meta.uid(),
        admin_uid: meta.uid(),
        gid: meta.gid(),
    };
    let server = Server::bind_with_clock(cfg, Arc::new(SystemClock)).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(server.serve_until(async {
        let _ = stopped.await;
    }));
    let sock = root.path().join("run/niobiumm/signer/signer.sock");
    let mut conn = BufReader::new(UnixStream::connect(&sock).await.unwrap());
    conn.get_mut()
        .write_all(b"{\"op\":\"ping\"}\n")
        .await
        .unwrap();
    let mut line = String::new();
    conn.read_line(&mut line).await.unwrap();
    assert!(line.contains("\"ok\":true"), "{line}");

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), served)
        .await
        .expect("serve_until returns well inside the grace period")
        .unwrap();
    line.clear();
    assert_eq!(
        conn.read_line(&mut line).await.unwrap(),
        0,
        "closed: {line}"
    );
    assert!(
        UnixStream::connect(&sock).await.is_err(),
        "no longer accepting"
    );
}

//! Whether a broken call reached the signer: a write refused outright never did, so it is
//! safe to send again; a break after the request was written may have been applied.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use nbm_proto::{CallError, SignerClient, SignerRequest};
use nbm_types::RealmId;
use tempfile::tempdir;
use tokio::io::AsyncBufReadExt;
use tokio::net::UnixListener;

fn drop_req() -> SignerRequest {
    SignerRequest::RealmDrop {
        realm_id: RealmId::parse("rlm_01jf0000000000000000000000").unwrap(),
    }
}

async fn client(dir: &std::path::Path, read_first: bool) -> SignerClient {
    let sock = dir.join("s.sock");
    std::fs::write(dir.join("uid-probe"), b"").unwrap();
    let uid = std::fs::metadata(dir.join("uid-probe")).unwrap().uid();
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        if read_first {
            // Takes the whole request, then closes without answering.
            let mut line = String::new();
            tokio::io::BufReader::new(s)
                .read_line(&mut line)
                .await
                .unwrap();
        }
    });
    let c = SignerClient::connect_with_timeouts(
        &sock,
        uid,
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    // Let the stub close its end (the signer's idle close, as the client sees it).
    tokio::time::sleep(Duration::from_millis(100)).await;
    c
}

#[tokio::test]
async fn a_write_refused_by_a_closed_peer_is_undelivered() {
    let dir = tempdir().unwrap();
    let mut c = client(dir.path(), false).await;
    let e = c.call(drop_req()).await.unwrap_err();
    assert!(matches!(e, CallError::Undelivered(_)), "{e}");
    // The connection is still broken; a later call on it is not sent.
    let e = c.call(SignerRequest::Ping {}).await.unwrap_err();
    assert!(e.to_string().contains("broken"), "{e}");
}

#[tokio::test]
async fn a_break_after_the_request_was_written_is_transport() {
    let dir = tempdir().unwrap();
    let mut c = client(dir.path(), true).await;
    let e = c.call(drop_req()).await.unwrap_err();
    assert!(matches!(e, CallError::Transport(_)), "{e}");
}

#[tokio::test]
async fn idle_for_counts_from_the_last_call() {
    let dir = tempdir().unwrap();
    let c = client(dir.path(), false).await;
    assert!(c.idle_for() >= Duration::from_millis(100));
    assert!(c.idle_for() < Duration::from_secs(5));
}

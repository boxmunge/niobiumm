#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::log::Logger;
use nbm_types::ErrorCode;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

/// Lets the paused clock run `d` forward, task wake-ups included.
async fn run_for(d: Duration) {
    tokio::time::sleep(d).await;
}

#[tokio::test(start_paused = true)]
async fn watcher_marks_down_then_up() {
    let (log, cap) = Logger::capture();
    let health = SignerHealth::up_now();
    let answering = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&answering);
    let probe = move || {
        let ok = flag.load(Ordering::Relaxed);
        async move {
            if ok {
                Ok(())
            } else {
                Err(NbmError::new(ErrorCode::Internal, None, "refused", "none"))
            }
        }
    };
    let watcher = tokio::spawn(run_watcher(health.clone(), log, probe));
    assert!(health.is_up(), "up until the ping is stale");
    run_for(STALE_AFTER + PROBE_EVERY).await;
    assert!(!health.is_up());
    let unreachable = || {
        cap.lines()
            .iter()
            .filter(|l| l["event"] == "signer_unreachable")
            .count()
    };
    assert_eq!(unreachable(), 1, "coalesced to one line a minute");
    answering.store(true, Ordering::Relaxed);
    run_for(PROBE_EVERY).await;
    assert!(health.is_up(), "back one probe after the signer answers");
    answering.store(false, Ordering::Relaxed);
    run_for(STALE_AFTER).await;
    assert!(!health.is_up(), "stale again once pings stop");
    watcher.abort();
}

#[tokio::test(start_paused = true)]
async fn force_overrides_the_verdict() {
    let h = SignerHealth::up_now();
    h.force(Some(false));
    assert!(!h.is_up());
    tokio::time::sleep(STALE_AFTER * 2).await;
    h.force(Some(true));
    assert!(h.is_up());
    h.force(None);
    assert!(!h.is_up(), "the real verdict is stale");
}

#[tokio::test(start_paused = true)]
async fn a_ping_exactly_stale_after_old_is_down() {
    let h = SignerHealth::up_now();
    tokio::time::sleep(STALE_AFTER - Duration::from_millis(1)).await;
    assert!(h.is_up());
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(!h.is_up());
}

/// The real probe over a real socket, on the real clock, under a short path.
#[tokio::test]
async fn probe_pings_a_real_socket() {
    let dir = tempfile::Builder::new().prefix("sh").tempdir().unwrap();
    let link = SignerLink {
        sock: dir.path().join("s.sock"),
        uid: std::fs::metadata(dir.path()).unwrap().uid(),
    };
    assert!(probe(&link).await.is_err(), "nothing listens yet");
    let listener = UnixListener::bind(&link.sock).unwrap();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut sock = BufReader::new(sock);
        let mut line = String::new();
        sock.read_line(&mut line).await.unwrap();
        assert!(line.contains("ping"), "{line}");
        sock.get_mut()
            .write_all(b"{\"ok\":true,\"result\":{}}\n")
            .await
            .unwrap();
    });
    probe(&link).await.unwrap();
}

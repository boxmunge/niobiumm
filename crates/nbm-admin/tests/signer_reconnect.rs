#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The admin's signer connection survives the signer's idle close (found by the 50k-line
//! finalise run, and by `identity retire` on a rehearsal box): a call on a connection idle
//! near the signer's limit goes on a new one, and a call the closed connection refused
//! outright is sent once more; a break after the request was written is repeated only for
//! the idempotent `realm.drop`.
mod common;
use common::{rid, Env};
use nbm_admin::ctx::SignerHandle;
use nbm_admin::paths::Paths;
use nbm_proto::SignerRequest;
use nbm_signer::{Server, SignerConfig};
use nbm_types::SystemClock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

const REALM: &str = "rlm_1j98f8jy4g2eer1tx49r1gsfjy";

#[tokio::test]
async fn idle_closed_connection_is_remade_for_every_call() {
    let env = Env::new();
    let cfg = SignerConfig {
        root: env.root.clone(),
        front_uid: env.uid,
        admin_uid: env.uid,
        gid: env.gid,
    };
    let server = Server::bind_with_clock(cfg, Arc::new(SystemClock))
        .unwrap()
        .with_idle_timeout(Duration::from_millis(150));
    tokio::spawn(server.serve());
    let admin = env.start_admin(Duration::from_secs(30)).await;
    let signer = &admin.ctx.signer;
    signer.call(SignerRequest::Ping {}).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    signer.call(SignerRequest::Ping {}).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let list = SignerRequest::KeyList {
        realm_id: rid(REALM),
    };
    // An unknown realm is the signer's refusal, not a transport failure.
    let e = signer.call(list).await.unwrap_err();
    assert!(!e.message.contains("I/O failed"), "{}", e.message);
    // A mutating call after an idle close goes through: `identity retire`'s realm.drop.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let register = SignerRequest::RealmRegister {
        realm_id: rid(REALM),
        issuer: "https://auth.example.com/r/shop".into(),
    };
    signer.call(register).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let drop_req = SignerRequest::RealmDrop {
        realm_id: rid(REALM),
    };
    signer.call(drop_req).await.unwrap();
}

/// A stand-in signer that never closes an idle connection: it answers every request with
/// `{}`, except that with `hang_up` it reads the first request and then closes that
/// connection without answering (a signer crash mid-call).
struct Stub {
    conns: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
}

fn stub_signer(env: &Env, hang_up: bool) -> Stub {
    let sock = env.root.join("run/niobiumm/signer/signer.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&sock).unwrap();
    let stub = Stub {
        conns: Arc::new(AtomicUsize::new(0)),
        requests: Arc::new(AtomicUsize::new(0)),
    };
    let (conns, requests) = (Arc::clone(&stub.conns), Arc::clone(&stub.requests));
    let hang_up = Arc::new(AtomicBool::new(hang_up));
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            conns.fetch_add(1, Ordering::SeqCst);
            let (requests, hang_up) = (Arc::clone(&requests), Arc::clone(&hang_up));
            tokio::spawn(async move {
                let mut s = BufReader::new(s);
                let mut line = String::new();
                while s.read_line(&mut line).await.unwrap() > 0 {
                    requests.fetch_add(1, Ordering::SeqCst);
                    if hang_up.swap(false, Ordering::SeqCst) {
                        return;
                    }
                    s.get_mut()
                        .write_all(b"{\"ok\":true,\"result\":{}}\n")
                        .await
                        .unwrap();
                    line.clear();
                }
            });
        }
    });
    stub
}

async fn handle(env: &Env) -> SignerHandle {
    SignerHandle::connect(
        Paths::new(env.root.clone()),
        env.uid,
        Duration::from_secs(5),
    )
    .await
    .unwrap()
}

/// `key.generate` and `key.activate` change the signer's keys, so a call that broke after it
/// was sent is never sent again: it may have been applied.
#[tokio::test]
async fn a_failure_after_the_request_was_sent_is_not_repeated() {
    let kid = "k1".to_string();
    for req in [
        SignerRequest::KeyGenerate {
            realm_id: rid(REALM),
        },
        SignerRequest::KeyActivate {
            realm_id: rid(REALM),
            kid,
        },
    ] {
        let env = Env::new();
        let stub = stub_signer(&env, true);
        let signer = handle(&env).await;
        let op = req.op_name();
        let e = signer.call(req).await.unwrap_err();
        assert!(
            e.message.contains("without answering"),
            "{op}: {}",
            e.message
        );
        assert_eq!(stub.requests.load(Ordering::SeqCst), 1, "{op}: sent once");
        assert_eq!(stub.conns.load(Ordering::SeqCst), 1, "{op}: no reconnect");
    }
}

/// `realm.drop` is idempotent on the signer (an unknown realm answers ok), so a call that
/// broke after it was sent goes once more on a new connection (`identity retire`).
#[tokio::test]
async fn a_broken_realm_drop_is_sent_once_more() {
    let env = Env::new();
    let stub = stub_signer(&env, true);
    let signer = handle(&env).await;
    signer
        .call(SignerRequest::RealmDrop {
            realm_id: rid(REALM),
        })
        .await
        .unwrap();
    assert_eq!(stub.requests.load(Ordering::SeqCst), 2, "sent twice");
    assert_eq!(stub.conns.load(Ordering::SeqCst), 2, "on a new connection");
}

#[tokio::test]
async fn a_connection_idle_near_the_signers_limit_is_remade_before_sending() {
    let env = Env::new();
    let stub = stub_signer(&env, false);
    let signer = handle(&env)
        .await
        .with_reconnect_after(Duration::from_millis(100));
    signer.call(SignerRequest::Ping {}).await.unwrap();
    signer.call(SignerRequest::Ping {}).await.unwrap();
    assert_eq!(
        stub.conns.load(Ordering::SeqCst),
        1,
        "a busy connection is kept"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    signer.call(SignerRequest::Ping {}).await.unwrap();
    assert_eq!(
        stub.conns.load(Ordering::SeqCst),
        2,
        "an idle one is remade first"
    );
    assert_eq!(stub.requests.load(Ordering::SeqCst), 3);
}

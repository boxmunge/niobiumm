#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use super::*;
use crate::http::test_env::Env;
use std::os::unix::fs::MetadataExt;
use tokio::net::UnixListener;

/// A socket at the signer's path that accepts and holds connections, owned by this uid.
fn fake_signer(env: &Env) -> (UnixListener, u32) {
    let sock = UnixListener::bind(env.paths.signer_sock()).unwrap();
    let uid = std::fs::metadata(env.paths.root()).unwrap().uid();
    (sock, uid)
}

#[tokio::test]
async fn ready_line_is_json() {
    let env = Env::new();
    let (_signer, uid) = fake_signer(&env);
    let cfg = FrontConfig {
        signer_uid: uid,
        ..env.front_config()
    };
    let (log, cap) = Logger::capture();
    let (addr, _serve) = bind(cfg, log, std::future::pending()).await.unwrap();
    let lines = cap.lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let first = &lines[0];
    assert_eq!(first["event"], "listening");
    assert_eq!(first["level"], "info");
    assert_eq!(first["role"], "front");
    assert!(first["ts"].is_string());
    assert_eq!(first["msg"], format!("listening {addr}"));
    assert_ne!(addr.port(), 0);
}

#[tokio::test]
async fn shutdown_stops_serving_and_returns_ok() {
    let env = Env::new();
    let (_signer, uid) = fake_signer(&env);
    let cfg = FrontConfig {
        signer_uid: uid,
        ..env.front_config()
    };
    let (log, cap) = Logger::capture();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let (addr, serve) = bind(cfg, log, async {
        let _ = stopped.await;
    })
    .await
    .unwrap();
    let served = tokio::spawn(serve);
    stop.send(()).unwrap();
    tokio::time::timeout(STOP_GRACE, served)
        .await
        .expect("an idle front stops at once")
        .unwrap()
        .unwrap();
    assert!(
        cap.lines().iter().any(|l| l["event"] == "stopping"),
        "{:?}",
        cap.lines()
    );
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn bind_refuses_a_bad_proxy_token_naming_the_path() {
    let env = Env::new();
    std::fs::write(env.paths.proxy_token(), "abc\n").unwrap();
    let (log, cap) = Logger::capture();
    let Err(e) = bind(env.front_config(), log, std::future::pending()).await else {
        panic!("bind accepted a malformed proxy token");
    };
    assert!(
        e.message
            .contains(&env.paths.proxy_token().display().to_string()),
        "{}",
        e.message
    );
    assert!(cap.lines().is_empty(), "no listening line");
    std::fs::remove_file(env.paths.proxy_token()).unwrap();
    let (log, _) = Logger::capture();
    let Err(e) = bind(env.front_config(), log, std::future::pending()).await else {
        panic!("bind accepted a missing proxy token");
    };
    assert!(e.message.contains("proxy-token"), "{}", e.message);
}

#[test]
fn state_resolves_the_root_once() {
    let env = Env::new();
    let link = env.paths.root().join("link");
    std::os::unix::fs::symlink(env.paths.root(), &link).unwrap();
    let cfg = FrontConfig {
        root: link,
        ..env.front_config()
    };
    let (log, _) = Logger::capture();
    let state = AppState::new(&cfg, log).unwrap();
    assert_eq!(state.paths().root(), env.paths.root());
}

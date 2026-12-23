#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::*;
use nbm_testkit::{assert_error_envelope, assert_success_envelope};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const LONG: Duration = Duration::from_secs(30);

async fn bare() -> (Env, Admin) {
    let env = Env::new();
    let _signer = env.start_signer().await;
    let admin = env.start_admin(LONG).await;
    (env, admin)
}

fn refusal(v: &Value) -> (&str, Option<&str>) {
    assert_error_envelope(v);
    (
        v["error"]["code"].as_str().unwrap(),
        v["error"]["field"].as_str(),
    )
}

#[tokio::test]
async fn ping_pongs() {
    let (_e, admin) = bare().await;
    let r = admin.call("ping", json!({})).await;
    assert_success_envelope("ping", &r);
    assert_eq!(r["id"], "t1");
    assert_eq!(r["result"], json!({"pong": true}));
}

#[tokio::test]
async fn a_connection_carries_requests_one_after_another() {
    let (_e, admin) = bare().await;
    let mut c = admin.connect().await;
    for i in 0..3 {
        let mut q = req("ping", json!({}));
        q["id"] = json!(format!("n{i}"));
        c.send(&q).await;
        let r = c.recv().await;
        assert_success_envelope("ping", &r);
        assert_eq!(r["id"], format!("n{i}"));
    }
}

#[tokio::test]
async fn unknown_op_refused_with_field_op() {
    let (_e, admin) = bare().await;
    let r = admin.call("realm.explode", json!({})).await;
    assert_eq!(refusal(&r), ("unknown_op", Some("/op")));
    assert_eq!(r["id"], "t1");
}

#[tokio::test]
async fn unknown_field_refused_with_pointer() {
    let (_e, admin) = bare().await;
    let r = admin
        .call("realm.status", json!({"realm": "shop", "extra": 1}))
        .await;
    assert_eq!(refusal(&r), ("unknown_field", Some("/args/extra")));
    let mut q = req("ping", json!({}));
    q["zzz"] = json!(1);
    let mut c = admin.connect().await;
    c.send(&q).await;
    assert_eq!(refusal(&c.recv().await), ("unknown_field", Some("/zzz")));
    let r = admin.call("health", json!({"x": 1})).await;
    assert_eq!(refusal(&r), ("unknown_field", Some("/args/x")));
}

#[tokio::test]
async fn missing_field_refused() {
    let (_e, admin) = bare().await;
    let r = admin.call("realm.status", json!({})).await;
    assert_eq!(refusal(&r), ("missing_field", Some("/args/realm")));
    let mut c = admin.connect().await;
    c.send(&json!({"v": 1, "id": "m1", "op": "ping", "args": {}}))
        .await;
    let r = c.recv().await;
    assert_eq!(refusal(&r), ("missing_field", Some("/actor")));
    assert_eq!(r["id"], "m1");
}

#[tokio::test]
async fn invalid_values_are_refused_at_their_pointer() {
    let (_e, admin) = bare().await;
    let r = admin
        .call("realm.status", json!({"realm": "Not A Slug"}))
        .await;
    assert_eq!(refusal(&r), ("invalid_value", Some("/args/realm")));
    let mut c = admin.connect().await;
    c.send(&json!({"v": 1, "id": "x".repeat(65), "op": "ping", "actor": "a", "args": {}}))
        .await;
    let r = c.recv().await;
    assert_eq!(refusal(&r), ("invalid_value", Some("/id")));
    assert_eq!(r["id"], Value::Null);
    c.send(&json!({"v": 1, "id": "a", "op": "ping", "actor": "a", "args": []}))
        .await;
    assert_eq!(refusal(&c.recv().await), ("invalid_value", Some("/args")));
}

#[tokio::test]
async fn bad_json_refused_and_the_connection_survives() {
    let (_e, admin) = bare().await;
    let mut c = admin.connect().await;
    c.send_raw(b"{not json").await;
    let r = c.recv().await;
    assert_eq!(refusal(&r), ("bad_json", None));
    assert_eq!(r["id"], Value::Null);
    c.send_raw(b"[1,2]").await;
    assert_eq!(refusal(&c.recv().await), ("bad_json", None));
    c.send(&req("ping", json!({}))).await;
    assert_success_envelope("ping", &c.recv().await);
}

#[tokio::test]
async fn a_non_utf8_line_is_bad_json() {
    let (_e, admin) = bare().await;
    let mut c = admin.connect().await;
    c.send_raw(b"{\"v\":1,\"id\":\"\xff\xfe\"}").await;
    let r = c.recv().await;
    assert_eq!(refusal(&r), ("bad_json", None));
    assert_eq!(r["id"], Value::Null);
    c.send(&req("ping", json!({}))).await;
    assert_success_envelope("ping", &c.recv().await);
}

#[tokio::test]
async fn unsupported_version_refused() {
    let (_e, admin) = bare().await;
    let mut c = admin.connect().await;
    c.send(&json!({"v": 2, "id": "v1", "op": "ping", "actor": "a", "args": {}}))
        .await;
    let r = c.recv().await;
    assert_eq!(refusal(&r), ("unsupported_version", Some("/v")));
    assert_eq!(r["id"], "v1");
}

#[tokio::test]
async fn oversize_line_refused_and_closed() {
    let (_e, admin) = bare().await;
    let mut c = admin.connect().await;
    // 524,289 bytes before the newline: one over the limit.
    let _ = c.w.write_all(&vec![b'a'; 524_289]).await;
    let _ = c.w.write_all(b"\n").await;
    let r = c.recv().await;
    assert_eq!(refusal(&r), ("request_too_large", None));
    assert_eq!(r["id"], Value::Null);
    assert!(
        c.closed_within(Duration::from_secs(5)).await,
        "connection must close"
    );
}

#[tokio::test]
async fn a_line_of_exactly_the_limit_is_read() {
    let (_e, admin) = bare().await;
    let mut c = admin.connect().await;
    let _ = c.w.write_all(&vec![b'a'; 524_288]).await;
    let _ = c.w.write_all(b"\n").await;
    // Read in full (not too large), then refused for what it is.
    assert_eq!(refusal(&c.recv().await), ("bad_json", None));
    c.send(&req("ping", json!({}))).await;
    assert_success_envelope("ping", &c.recv().await);
}

#[tokio::test]
async fn idle_connection_closed_after_the_idle_time() {
    let env = Env::new();
    let _signer = env.start_signer().await;
    let admin = env.start_admin(Duration::from_millis(300)).await;
    let mut c = admin.connect().await;
    assert!(c.closed_within(Duration::from_secs(5)).await);
    // A fresh connection that talks is not closed while it does.
    let mut c = admin.connect().await;
    c.send(&req("ping", json!({}))).await;
    assert_success_envelope("ping", &c.recv().await);
}

#[tokio::test]
async fn a_client_that_hangs_up_right_after_sending_does_not_hurt_the_server() {
    let (_e, admin) = bare().await;
    for _ in 0..20 {
        let mut c = admin.connect().await;
        c.send(&req("health", json!({}))).await;
        drop(c);
    }
    assert_success_envelope("ping", &admin.call("ping", json!({})).await);
}

#[tokio::test]
async fn the_socket_is_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let (_e, admin) = bare().await;
    let mode = std::fs::metadata(&admin.sock).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// Start-up creates the marker directory `front` touches, at mode 2770.
#[tokio::test]
async fn start_up_creates_the_marker_directory() {
    use std::os::unix::fs::PermissionsExt;
    let (env, _admin) = bare().await;
    let m = std::fs::metadata(env.lib("data/outbox-pending")).unwrap();
    assert!(m.is_dir());
    assert_eq!(m.permissions().mode() & 0o7777, 0o2770);
}

/// A fresh mount root has no `data/realms/` (prepare-mounts creates only `data`): start-up
/// creates it at mode 3770, so the first `realm.apply` can create its store there and nobody
/// else can remove or replace a store in it. `data/` gains the sticky bit too.
#[tokio::test]
async fn start_up_creates_the_store_directory() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    std::fs::remove_dir(env.lib("data/realms")).unwrap();
    let _signer = env.start_signer().await;
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let _admin = nbm_admin::Server::bind(cfg).await.unwrap();
    let m = std::fs::metadata(env.lib("data/realms")).unwrap();
    assert!(m.is_dir());
    assert_eq!(m.permissions().mode() & 0o7777, 0o3770);
    let data = std::fs::metadata(env.lib("data")).unwrap();
    assert_eq!(data.permissions().mode() & 0o1000, 0o1000);
}

/// A start-up that ended before admin was serving makes the next one bind first and finish
/// its work on the stores afterwards; a start-up that finishes leaves no note.
#[tokio::test]
async fn after_an_unfinished_start_up_admin_serves_first() {
    let env = Env::new();
    let note = env.root.join("run/niobiumm/admin/starting");
    std::fs::create_dir_all(note.parent().unwrap()).unwrap();
    std::fs::write(&note, b"").unwrap();
    let _signer = env.start_signer().await;
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let admin = nbm_admin::Server::bind(cfg).await.unwrap();
    assert!(admin.recovery().recovered.is_empty());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while note.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "start-up work never finished"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    drop(admin);
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let _again = nbm_admin::Server::bind(cfg).await.unwrap();
    assert!(!note.exists());
}

/// An existing store directory keeps its mode and gains the sticky bit.
#[tokio::test]
async fn start_up_gives_an_existing_store_directory_the_sticky_bit() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let dir = env.lib("data/realms");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2770)).unwrap();
    let _signer = env.start_signer().await;
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let _admin = nbm_admin::Server::bind(cfg).await.unwrap();
    let m = std::fs::metadata(&dir).unwrap();
    assert_eq!(m.permissions().mode() & 0o7777, 0o3770);
}

/// A file where the marker directory belongs stops admin before it serves.
#[tokio::test]
async fn a_file_at_the_marker_directory_refuses_start_up() {
    let env = Env::new();
    let _signer = env.start_signer().await;
    std::fs::write(env.lib("data/outbox-pending"), b"").unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let err = nbm_admin::Server::bind(cfg).await.err().unwrap();
    assert!(
        err.message.contains("is not a directory"),
        "{}",
        err.message
    );
}

/// An existing marker directory with the wrong mode stops admin before it serves.
#[tokio::test]
async fn a_marker_directory_with_the_wrong_mode_refuses_start_up() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let _signer = env.start_signer().await;
    let dir = env.lib("data/outbox-pending");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let err = nbm_admin::Server::bind(cfg).await.err().unwrap();
    assert!(err.message.contains("must be mode 2770"), "{}", err.message);
}

/// A missing export directory stops admin before it serves.
#[tokio::test]
async fn a_missing_export_directory_refuses_start_up() {
    let env = Env::new();
    let _signer = env.start_signer().await;
    std::fs::remove_dir(env.lib("export")).unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let err = nbm_admin::Server::bind(cfg).await.err().unwrap();
    assert!(err.message.contains("cannot list"), "{}", err.message);
}

/// Start-up removes leftover partial export files and keeps published ones.
#[tokio::test]
async fn start_up_sweeps_partial_export_files() {
    let env = Env::new();
    let _signer = env.start_signer().await;
    let (partial, kept) = (
        env.lib("export/a.sqlite.partial-42-0"),
        env.lib("export/a.sqlite"),
    );
    std::fs::write(&partial, b"half").unwrap();
    std::fs::write(&kept, b"done").unwrap();
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let _server = nbm_admin::Server::bind(cfg).await.unwrap();
    assert!(!partial.exists());
    assert!(kept.exists());
}

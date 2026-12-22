#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The binary's roles: mount checks, health checks and start order (contract §2.2 to §2.4).
use nbm_testkit::{Harness, Role};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_niobiumm");

fn run_role(h: &Harness, role: &str) -> (Option<i32>, String) {
    let out = h.command(&[role]).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn mount_check_names_missing_path() {
    let h = Harness::new(BIN);
    let journal = h.lib("journal");
    std::fs::remove_dir(&journal).unwrap();
    let (code, err) = run_role(&h, "admin");
    assert_eq!(code, Some(1), "{err}");
    assert!(err.contains(&journal.display().to_string()), "{err}");
    // The first mismatch in table order is the one named, even with later ones broken too.
    let witness = h.lib("witness");
    std::fs::remove_dir(&witness).unwrap();
    let (_, err) = run_role(&h, "admin");
    assert!(
        err.contains(&journal.display().to_string()) && !err.contains("witness"),
        "{err}"
    );
    // front: no proxy token.
    let h = Harness::new(BIN);
    let token = h.path("etc/niobiumm/proxy-token");
    std::fs::write(&token, "not a token\n").unwrap();
    let (code, err) = run_role(&h, "front");
    assert_eq!(code, Some(1));
    assert!(
        err.contains(&token.display().to_string()) && err.contains("64 lowercase hex"),
        "{err}"
    );
    std::fs::remove_file(&token).unwrap();
    let (_, err) = run_role(&h, "front");
    assert!(err.contains(&token.display().to_string()), "{err}");
    // signer needs only keys and its socket directory.
    let h = Harness::new(BIN);
    let keys = h.lib("keys");
    std::fs::remove_dir(&keys).unwrap();
    let (_, err) = run_role(&h, "signer");
    assert!(err.contains(&keys.display().to_string()), "{err}");
}

#[test]
fn mount_check_names_unwritable_rw_path() {
    let h = Harness::new(BIN);
    let config = h.lib("config");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::File::create(config.join("probe")).is_ok() {
        return; // running as root: a read-only mode proves nothing
    }
    let (code, err) = run_role(&h, "admin");
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains(&config.display().to_string()) && err.contains("writable"),
        "{err}"
    );
    // front mounts config read-only: the same directory is fine for it.
    let mut h = h;
    h.spawn(Role::Signer, &[]);
    h.spawn(Role::Front, &[]);
    assert!(h.healthcheck(Role::Front).0);
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn roles_log_the_mounts_they_see() {
    let mut h = Harness::new(BIN);
    h.spawn(Role::Signer, &[]);
    let log = h.log(Role::Signer);
    assert!(
        log.contains("signer: mounts ok:") && log.contains("keys rw"),
        "{log}"
    );
}

#[test]
fn unknown_arguments_exit_2_with_usage() {
    let h = Harness::new(BIN);
    for args in [
        &["bogus"][..],
        &["admin", "--nope"],
        &[],
        &["healthcheck"],
        &["admin", "--root"],
    ] {
        let out = std::process::Command::new(BIN).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("usage:"),
            "{args:?}"
        );
    }
    drop(h);
}

#[test]
fn healthcheck_admin_pings() {
    let mut h = Harness::start(BIN, &[Role::Signer, Role::Admin]);
    assert!(h.healthcheck(Role::Admin).0);
    assert!(h.healthcheck(Role::Signer).0);
    h.kill(Role::Admin);
    let (ok, err) = h.healthcheck(Role::Admin);
    assert!(!ok);
    assert!(err.contains("admin.sock"), "{err}");
    h.kill(Role::Signer);
    let (ok, err) = h.healthcheck(Role::Signer);
    assert!(!ok);
    assert!(err.contains("signer.sock"), "{err}");
}

#[test]
fn front_serves_healthz_only_and_tracks_the_signer() {
    let mut h = Harness::start(BIN, &[Role::Signer, Role::Front]);
    let port = h.front_port.unwrap();
    let get = |path: &str| -> String {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    let ok = get("/healthz");
    assert!(ok.starts_with("HTTP/1.1 200") && ok.ends_with("ok"), "{ok}");
    // Everything but /healthz needs the proxy token; with it, an unknown realm is a 404 page.
    assert!(get("/r/shop/anything").starts_with("HTTP/1.1 403"));
    let token = "ab".repeat(32);
    let r = h
        .send(&nbm_testkit::http::Req::get("/r/shop/anything").proxied("auth.example.com", &token));
    assert_eq!(r.status, 404);
    assert!(String::from_utf8_lossy(&r.body).contains("data-page=\"error\""));
    assert!(h.healthcheck(Role::Front).0);
    h.kill(Role::Signer);
    let down = get("/healthz");
    assert!(
        down.starts_with("HTTP/1.1 503") && down.contains("signer"),
        "{down}"
    );
    assert!(!h.healthcheck(Role::Front).0);
}

#[test]
fn start_order_front_waits_for_signer_then_exits_naming_socket() {
    // No signer: front retries for its window, then exits non-zero naming the socket.
    let mut h = Harness::new(BIN);
    h.spawn_with(Role::Front, &[], &["--signer-wait-seconds", "2"]);
    let status = h.wait_exit(Role::Front, Duration::from_secs(20));
    assert_eq!(status.code(), Some(1));
    let log = h.log(Role::Front);
    assert!(log.contains("signer.sock"), "{log}");
    // Signer late: front waits and then serves.
    h.spawn_with(Role::Front, &[], &["--signer-wait-seconds", "20"]);
    std::thread::sleep(Duration::from_millis(800));
    h.spawn(Role::Signer, &[]);
    h.wait_ready(Role::Front);
    assert!(h.healthcheck(Role::Front).0);
    // Admin the same: with no signer it exits non-zero naming the socket.
    let mut h = Harness::new(BIN);
    h.spawn_with(Role::Admin, &[], &["--signer-wait-seconds", "2"]);
    let status = h.wait_exit(Role::Admin, Duration::from_secs(20));
    assert_eq!(status.code(), Some(1));
    assert!(
        h.log(Role::Admin).contains("signer.sock"),
        "{}",
        h.log(Role::Admin)
    );
    // And a late signer is waited for.
    h.spawn_with(Role::Admin, &[], &["--signer-wait-seconds", "20"]);
    std::thread::sleep(Duration::from_millis(800));
    h.spawn(Role::Signer, &[]);
    h.wait_ready(Role::Admin);
    assert!(h.healthcheck(Role::Admin).0);
}

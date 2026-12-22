#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::os::unix::fs::PermissionsExt;

fn run(a: Action, paths: &Paths) -> Value {
    outcome(a, dispatch(a, paths, &Params::default()), None)
}

fn paths() -> (tempfile::TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path().canonicalize().unwrap());
    std::fs::create_dir_all(paths.config_dir()).unwrap();
    (dir, paths)
}

#[test]
fn write_into_unwritable_dir_reports_errno() {
    let (_dir, paths) = paths();
    let cfg = paths.config_dir();
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o500)).unwrap();
    let out = run(Action::WriteConfig, &paths);
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    // EACCES as a non-root user here; the read-only mount gives EROFS in containers.
    assert_eq!(out["ok"], false, "{out}");
    assert_eq!(out["errno"], 13, "{out}");
    assert!(!cfg.join("containment-probe").exists());
}

#[test]
fn successful_write_reports_ok() {
    let (_dir, paths) = paths();
    let out = run(Action::WriteConfig, &paths);
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["errno"], Value::Null);
}

#[test]
fn read_environ_returns_names_not_values() {
    let token = b"ab".repeat(32);
    let mut environ = b"PATH=/bin\0CONTAINMENT_PROBE_VALUE=zzzz-secret\0no-equals-value\0".to_vec();
    let detail = probes::environ_detail(&environ, &token);
    let out = outcome(Action::ReadEnviron, Ok(detail), None);
    let wire = out.to_string();
    assert!(!wire.contains("zzzz-secret"), "{wire}");
    assert!(!wire.contains("/bin"), "{wire}");
    assert!(
        !wire.contains("no-equals"),
        "an entry without `=` is skipped: {wire}"
    );
    assert_eq!(
        out["detail"]["names"],
        json!(["PATH", "CONTAINMENT_PROBE_VALUE"])
    );
    assert_eq!(out["detail"]["token_in_env"], false);
    environ.extend_from_slice(b"LEAK=");
    environ.extend_from_slice(&token);
    environ.push(0);
    let detail = probes::environ_detail(&environ, &token);
    assert_eq!(detail["token_in_env"], true);
    assert!(!detail.to_string().contains("abab"), "{detail}");
}

#[test]
fn replace_sock_reports_the_first_error() {
    let (_dir, paths) = paths();
    let out = run(Action::ReplaceSignerSock, &paths);
    assert_eq!(out["ok"], false);
    assert_eq!(out["errno"], 2, "{out}");
}

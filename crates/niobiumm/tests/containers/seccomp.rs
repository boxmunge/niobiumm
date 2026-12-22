//! Per-role seccomp profiles: the reference compose file applies `deploy/seccomp/<role>.json`
//! to each service, the stack runs healthy under them, and a syscall a profile lacks is refused.
use crate::stack::{image_ref, runtime_default_override, seccomp_dir, Stack, SERVICES};
use serde_json::Value;
use std::process::{Command, Output};

fn profile(role: &str) -> Value {
    let path = seccomp_dir().join(format!("{role}.json"));
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()))
}

#[test]
#[ignore = "container test: needs Docker, the built image, the profiles and passwordless sudo; run by the CI image job"]
fn stacks_run_under_role_seccomp_profiles() {
    let s = Stack::prepare("seccomp");
    s.up_wait();
    for svc in SERVICES {
        let c = s.inspect(svc);
        assert_eq!(c["State"]["Health"]["Status"], "healthy", "{svc} health");
        let opts = c["HostConfig"]["SecurityOpt"]
            .as_array()
            .unwrap_or_else(|| panic!("{svc} has no SecurityOpt"));
        assert_eq!(opts.len(), 2, "{svc} security_opt: {opts:?}");
        assert_eq!(opts[0], "no-new-privileges:true", "{svc} security_opt");
        // Docker stores the profile's content, not its path: a profile that compose dropped
        // or resolved elsewhere would leave the runtime default here.
        let applied = opts[1]
            .as_str()
            .and_then(|o| o.strip_prefix("seccomp="))
            .unwrap_or_else(|| panic!("{svc} second security_opt is not seccomp=: {opts:?}"));
        let applied: Value = serde_json::from_str(applied)
            .unwrap_or_else(|e| panic!("{svc} applied seccomp profile is not JSON: {e}"));
        assert_eq!(applied, profile(svc), "{svc} runs under {svc}.json");
        assert_eq!(
            applied["defaultAction"], "SCMP_ACT_ERRNO",
            "{svc} default action"
        );
        // runc's exec path (the HEALTHCHECK and `docker exec`) runs under the profile too.
        let out = s.exec(svc, &["healthcheck", svc]);
        assert!(
            out.status.success(),
            "{svc} healthcheck under its profile failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Arm64 (not measured yet) and the container proofs add this override; the stack then
/// runs healthy with no `seccomp=` option, that is under Docker's runtime default profile.
#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn runtime_default_override_drops_the_profiles() {
    let s = Stack::prepare("rtdefault").with_files(&[runtime_default_override()]);
    s.up_wait();
    for svc in SERVICES {
        let c = s.inspect(svc);
        assert_eq!(c["State"]["Health"]["Status"], "healthy", "{svc} health");
        assert_eq!(
            c["HostConfig"]["SecurityOpt"],
            serde_json::json!(["no-new-privileges:true"]),
            "{svc} runs under the runtime default profile"
        );
    }
}

/// `healthcheck front` in a throwaway container of the image, under `<profile>.json`.
fn healthcheck_front_under(profile: &str) -> Output {
    let opt = format!(
        "seccomp={}",
        seccomp_dir().join(format!("{profile}.json")).display()
    );
    let mut cmd = Command::new("docker");
    cmd.args(["run", "--rm", "--read-only", "--cap-drop", "ALL"])
        .args([
            "--security-opt",
            "no-new-privileges:true",
            "--security-opt",
            &opt,
        ])
        .args(["--user", "64101:64100", "--network", "none", &image_ref()])
        .args(["healthcheck", "front"]);
    cmd.output()
        .unwrap_or_else(|e| panic!("cannot run {cmd:?}: {e}"))
}

/// No container profile can refuse `execve` (runc execs the entrypoint after loading
/// the filter), so the refusal is shown with `socket(AF_INET)`: the signer profile allows
/// only `AF_UNIX`, so `healthcheck front` under it fails with EPERM, while under the front
/// profile the same connect reaches the (absent) port and gets ECONNREFUSED.
#[test]
#[ignore = "container test: needs Docker, the built image and the profiles; run by the CI image job"]
fn forbidden_syscall_is_refused() {
    let refused = healthcheck_front_under("signer");
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success(),
        "healthcheck front under signer.json passed"
    );
    assert!(
        err.contains("cannot connect to front on port 7441") && err.contains("(os error 1)"),
        "socket(AF_INET) under signer.json is not refused with EPERM: {err}"
    );

    let control = healthcheck_front_under("front");
    let err = String::from_utf8_lossy(&control.stderr);
    assert!(
        !control.status.success(),
        "healthcheck front passed with no front running"
    );
    // `(os error 1)` with its closing parenthesis: `os error 1` is a prefix of `os error 111`.
    assert!(
        err.contains("(os error 111)") && !err.contains("(os error 1)"),
        "under front.json the connect should be refused by the network, not seccomp: {err}"
    );
}

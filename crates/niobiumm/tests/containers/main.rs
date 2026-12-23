#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! Contract checks against the built image and the reference compose file.
//! Run by the image CI job: `NBM_IMAGE=<ref> NBM_SECCOMP_DIR=<abs dir> cargo test -p niobiumm --features test-hooks --test containers -- --ignored --test-threads=1`.
//! Run them serially: the ingress network name is shared by all compose projects. `Stack` also holds a process-wide lock.
//! `rss::idle_rss_within_budget_64_realms` and `containment::containment_proof_in_containers` run
//! in the `container-proofs` workflow (nightly and on dispatch); the PR image job skips them.
mod containment;
#[path = "../support/containment_flow.rs"]
mod containment_flow;
mod enrol;
mod gate_latency;
mod rss;
mod seccomp;
mod stack;
mod wire;

use serde_json::Value;
use stack::{
    final_base_image, image_file_tar, image_inspect, image_paths, nbm_image, started_at_nanos,
    Stack, SERVICES,
};
use std::collections::BTreeSet;
use std::time::Duration;

fn started(s: &Stack, svc: &str) -> i128 {
    started_at_nanos(
        s.inspect(svc)["State"]["StartedAt"]
            .as_str()
            .expect("StartedAt"),
    )
}

fn str_list(v: &Value) -> Vec<String> {
    match v {
        Value::Null => Vec::new(),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().expect("string element").to_string())
            .collect(),
        other => panic!("expected an array or null, got {other}"),
    }
}

fn is_empty(v: &Value) -> bool {
    v.is_null()
        || v.as_array().is_some_and(Vec::is_empty)
        || v.as_object().is_some_and(|o| o.is_empty())
}

fn mounts(info: &Value) -> BTreeSet<(String, bool)> {
    info["Mounts"]
        .as_array()
        .expect("Mounts")
        .iter()
        .map(|m| {
            (
                m["Destination"].as_str().expect("Destination").to_string(),
                m["RW"].as_bool().expect("RW"),
            )
        })
        .collect()
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn containers_start_in_order_and_report_healthy() {
    let s = Stack::prepare("order");
    s.up_wait();
    for svc in SERVICES {
        assert_eq!(
            s.inspect(svc)["State"]["Health"]["Status"],
            "healthy",
            "{svc}"
        );
    }
    let (sg, ad, fr) = (
        started(&s, "signer"),
        started(&s, "admin"),
        started(&s, "front"),
    );
    assert!(
        sg < ad && ad < fr,
        "start order signer {sg} < admin {ad} < front {fr}"
    );
    let img = s.inspect("signer")["Image"].clone();
    assert_eq!(s.inspect("admin")["Image"], img);
    assert_eq!(s.inspect("front")["Image"], img);
    let out = s.exec("front", &["healthcheck", "front"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn front_cannot_reach_admin_socket() {
    let s = Stack::prepare("isolate");
    s.up_wait();
    let out = s.exec("front", &["healthcheck", "admin"]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("/run/niobiumm/admin/admin.sock"),
        "stderr: {err}"
    );
    let ctl = s.exec("admin", &["healthcheck", "admin"]);
    assert_eq!(
        ctl.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ctl.stderr)
    );
    let m = mounts(&s.inspect("front"));
    for gone in [
        "/run/niobiumm/admin",
        "/var/lib/niobiumm/journal",
        "/var/lib/niobiumm/keys",
    ] {
        assert!(!m.iter().any(|(d, _)| d == gone), "front mounts {gone}");
    }
    for ro in [
        "/var/lib/niobiumm/config",
        "/var/lib/niobiumm/witness",
        "/run/niobiumm/signer",
    ] {
        assert!(
            m.contains(&(ro.to_string(), false)),
            "front must mount {ro} read-only: {m:?}"
        );
    }
}

struct Expect {
    svc: &'static str,
    user: &'static str,
    groups: &'static [&'static str],
    mem: i64,
    pids: i64,
    mounts: &'static [(&'static str, bool)],
}

const EXPECT: [Expect; 3] = [
    Expect {
        svc: "signer",
        user: "64102:64102",
        groups: &["64100"],
        mem: 33_554_432,
        pids: 16,
        mounts: &[
            ("/var/lib/niobiumm/keys", true),
            ("/run/niobiumm/signer", true),
        ],
    },
    Expect {
        svc: "admin",
        user: "64103:64100",
        groups: &[],
        mem: 67_108_864,
        pids: 32,
        mounts: &[
            ("/var/lib/niobiumm/data", true),
            ("/var/lib/niobiumm/config", true),
            ("/var/lib/niobiumm/journal", true),
            ("/var/lib/niobiumm/witness", true),
            ("/var/lib/niobiumm/export", true),
            ("/run/niobiumm/signer", false),
            ("/run/niobiumm/admin", true),
        ],
    },
    Expect {
        svc: "front",
        user: "64101:64100",
        groups: &[],
        mem: 100_663_296,
        pids: 64,
        mounts: &[
            ("/var/lib/niobiumm/data", true),
            ("/var/lib/niobiumm/config", false),
            ("/var/lib/niobiumm/witness", false),
            ("/run/niobiumm/signer", false),
            ("/etc/niobiumm/proxy-token", false),
        ],
    },
];

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn compose_settings_match_contract() {
    let s = Stack::prepare("settings");
    s.up_wait();
    let image_env = image_inspect()["Config"]["Env"].clone();
    for e in &EXPECT {
        let c = s.inspect(e.svc);
        let (cfg, host) = (&c["Config"], &c["HostConfig"]);
        let who = e.svc;
        assert_eq!(cfg["User"], e.user, "{who} user");
        assert_eq!(str_list(&host["GroupAdd"]), e.groups, "{who} group_add");
        assert_eq!(host["ReadonlyRootfs"], true, "{who} read-only rootfs");
        assert_eq!(str_list(&host["CapDrop"]), ["ALL"], "{who} cap_drop");
        assert!(is_empty(&host["CapAdd"]), "{who} cap_add");
        // The applied profile's content is checked against the file in seccomp.rs.
        let opts = str_list(&host["SecurityOpt"]);
        assert_eq!(opts.len(), 2, "{who} security_opt: {opts:?}");
        assert_eq!(opts[0], "no-new-privileges:true", "{who} security_opt");
        assert!(
            opts[1].starts_with("seccomp="),
            "{who} security_opt: {opts:?}"
        );
        assert_eq!(host["Privileged"], false, "{who} privileged");
        assert_eq!(host["Memory"], e.mem, "{who} memory");
        assert_eq!(host["PidsLimit"], e.pids, "{who} pids");
        assert!(is_empty(&host["Tmpfs"]), "{who} tmpfs");
        assert!(is_empty(&host["PortBindings"]), "{who} ports");
        if who == "front" {
            let nets: Vec<&String> = c["NetworkSettings"]["Networks"]
                .as_object()
                .expect("Networks")
                .keys()
                .collect();
            assert_eq!(nets, ["boxmunge-idp-ingress"], "front networks");
        } else {
            assert_eq!(host["NetworkMode"], "none", "{who} network");
        }
        let want: BTreeSet<(String, bool)> = e
            .mounts
            .iter()
            .map(|(d, rw)| (d.to_string(), *rw))
            .collect();
        assert_eq!(mounts(&c), want, "{who} mounts");
        assert_eq!(cfg["Env"], image_env, "{who} env");
        assert_eq!(
            str_list(&cfg["Entrypoint"]),
            ["/niobiumm"],
            "{who} entrypoint"
        );
        assert_eq!(str_list(&cfg["Cmd"]), [who], "{who} cmd");
    }
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn image_labels_match_contract() {
    let img = image_inspect();
    let labels = &img["Config"]["Labels"];
    assert_eq!(
        labels["org.opencontainers.image.version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(labels["niobiumm.contract"], "2");
    assert_eq!(labels["org.opencontainers.image.licenses"], "Apache-2.0");
    assert_eq!(labels["niobiumm.build"], "release");
    // The pinned distroless :nonroot base sets User "65532"; compose sets the real uid per container.
    assert_eq!(img["Config"]["User"], "65532");
    assert!(img["Config"]["Cmd"].is_null(), "image sets no Cmd");
    assert!(
        img["Config"]["Healthcheck"].is_null(),
        "image sets no Healthcheck"
    );
    assert_eq!(img["Os"], "linux");
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn image_ships_the_licence() {
    let tar = image_file_tar("/usr/share/doc/niobiumm/LICENSE");
    let text = String::from_utf8_lossy(&tar);
    assert!(
        text.contains("Apache License") && text.contains("Version 2.0"),
        "the image's LICENSE is the Apache 2.0 text"
    );
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn image_contains_only_runtime_files() {
    // The image is public: besides the distroless base's own files (listed from the pinned
    // base, so the allowlist cannot drift) it holds only the binary and the licence.
    let mut allowed: BTreeSet<String> = image_paths(&final_base_image()).into_iter().collect();
    for p in [
        "niobiumm",
        "usr",
        "usr/share",
        "usr/share/doc",
        "usr/share/doc/niobiumm",
        "usr/share/doc/niobiumm/LICENSE",
    ] {
        allowed.insert(p.to_owned());
    }
    let paths = image_paths(&nbm_image());
    for p in &paths {
        let p = p.trim_start_matches("./");
        assert!(
            allowed.contains(p),
            "the image holds {p:?}, which is neither the base's, the binary nor the licence"
        );
        for leak in [".git", "src/", "Cargo.toml", "target/", ".cargo"] {
            assert!(!p.contains(leak), "the image holds {p:?} ({leak})");
        }
    }
    assert!(
        paths.iter().any(|p| p == "niobiumm"),
        "the binary is present"
    );
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn front_exits_naming_signer_socket_without_signer() {
    let s = Stack::prepare("nosigner").without_restart();
    s.compose_ok(&["up", "-d", "--no-deps", "front"]);
    assert_ne!(s.wait_exited("front", Duration::from_secs(60)), 0);
    let logs = s.logs("front");
    assert!(
        logs.contains("/run/niobiumm/signer/signer.sock"),
        "logs: {logs}"
    );
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn front_refuses_malformed_proxy_token() {
    let s = Stack::prepare("badtoken").without_restart();
    s.overwrite_root_file("etc/niobiumm/proxy-token", b"abc\n");
    s.compose_ok(&[
        "up",
        "-d",
        "--wait",
        "--wait-timeout",
        "120",
        "signer",
        "admin",
    ]);
    s.compose_ok(&["up", "-d", "--no-deps", "front"]);
    assert_ne!(s.wait_exited("front", Duration::from_secs(30)), 0);
    let logs = s.logs("front");
    assert!(logs.contains("/etc/niobiumm/proxy-token"), "logs: {logs}");
    assert!(logs.contains("64 lowercase hex"), "logs: {logs}");
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn missing_host_path_fails_compose_up() {
    let s = Stack::prepare("nopath");
    s.sudo_rm_rf("var/lib/niobiumm/export");
    let out = s.compose(&["up", "-d", "--no-deps", "admin"]);
    assert!(
        !out.status.success(),
        "compose up must fail without the export directory"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("var/lib/niobiumm/export"), "stderr: {err}");
    assert!(
        !s.root().join("var/lib/niobiumm/export").exists(),
        "compose must not create the host path"
    );
}

//! Spec §18.4 in containers: the containment-demo image (`NBM_DEMO_IMAGE`) runs
//! the reference compose stack, and `front`, acting as an attacker would, is refused by the
//! mounts, the network and the signer with exact errors. The shared
//! plant-and-defeat scenario then runs against the real uids and mounts.
use crate::containment_flow::{plants_are_defeated, provision, DemoBox, AUTH};
use crate::stack::{demo_image_ref, Stack};
use crate::wire::Conn;
use nbm_testkit::assert_success_envelope;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const EACCES: i64 = 13;
const EROFS: i64 = 30;
const ENETUNREACH: i64 = 101;

struct StackBox {
    s: Stack,
    addr: String,
    token: String,
}

impl DemoBox for StackBox {
    fn demo(&mut self, action: &str, query: &str) -> Value {
        let req = format!(
            "POST /__containment/{action}?{query} HTTP/1.1\r\nHost: {AUTH}\r\n\
             X-Idp-Proxy: {}\r\nX-Forwarded-For: 192.0.2.10\r\nX-Forwarded-Proto: https\r\n\
             Content-Length: 0\r\n\r\n",
            self.token
        );
        let (status, head, body) = Conn::open(&self.addr).exchange_body(req.as_bytes());
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, 200, "{action}?{query}: {head}{text}");
        serde_json::from_slice(&body).unwrap_or_else(|e| panic!("{action}: {e}: {text}"))
    }

    fn admin(&mut self, op: &str, args: Value) -> Value {
        let reply = self.s.admin_call(op, args);
        assert_success_envelope(op, &reply);
        reply["result"].clone()
    }

    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        self.s.sudo_read(rel)
    }

    fn exists(&self, rel: &str) -> bool {
        self.s.sudo_exists(rel)
    }

    fn restart_admin(&mut self) {
        self.s.restart("admin");
        self.admin("ping", json!({}));
    }

    fn symlink_store(&mut self, realm: &str, target: &str) {
        let store = |id: &str| format!("var/lib/niobiumm/data/realms/{id}.sqlite");
        let (link, aside) = (store(realm), format!("{}.orig", store(realm)));
        assert!(self.s.sudo_is_file(&link), "{link} is not a regular file");
        let query = format!("realm={realm}&target={target}");
        refused_with(self, "symlink-store", &query, EPERM);
        assert!(
            self.s.sudo_is_file(&link) && !self.exists(&aside),
            "front's refused symlink-store changed {link}"
        );
        // The link front would have made: its target is the path inside the containers.
        self.s
            .plant_link(&link, &aside, &format!("/{}", store(target)), FRONT_UID_GID);
    }
}

/// `front`'s user in deploy/compose.yaml.
const FRONT_UID_GID: &str = "64101:64100";

fn demo_image_config() -> Value {
    let image = demo_image_ref();
    let out = Command::new("docker")
        .args(["image", "inspect", &image])
        .output()
        .expect("run docker image inspect");
    assert!(out.status.success(), "docker image inspect {image} failed");
    let v: Value = serde_json::from_slice(&out.stdout).expect("docker image inspect emits JSON");
    v[0]["Config"].clone()
}

/// `front`'s mounts as `destination -> writable`, and whether its root filesystem is read-only.
fn front_mounts(s: &Stack) -> (BTreeMap<String, bool>, bool) {
    let info = s.inspect("front");
    let mounts = info["Mounts"]
        .as_array()
        .expect("Mounts")
        .iter()
        .map(|m| {
            let dest = m["Destination"].as_str().expect("Destination").to_owned();
            (dest, m["RW"].as_bool().expect("RW"))
        })
        .collect();
    let ro_root = info["HostConfig"]["ReadonlyRootfs"] == true;
    (mounts, ro_root)
}

/// A write into a read-only mount is refused, and the read-only mount is the reason: the mount
/// is asserted read-only, and the errno is EROFS or, when the kernel's permission check on an
/// existing inode runs before its read-only-mount check (opening an existing file for
/// writing), EACCES. Either way the write never happens.
fn refused_read_only(b: &mut StackBox, action: &str, query: &str, ro: bool, what: &str) {
    assert!(ro, "{what} is not mounted read-only in front");
    let out = b.demo(action, query);
    assert_eq!(out["ok"], false, "{action} succeeded: {out}");
    let errno = out["errno"].as_i64();
    assert!(
        errno == Some(EROFS) || errno == Some(EACCES),
        "{action}: expected EROFS or EACCES on the read-only {what}: {out}"
    );
}

/// `front`'s refused outcome for `action` must carry exactly `errno`.
fn refused_with(b: &mut StackBox, action: &str, query: &str, errno: i64) -> Value {
    let out = b.demo(action, query);
    assert_eq!(out["ok"], false, "{action} succeeded: {out}");
    assert_eq!(out["errno"], json!(errno), "{action}: {out}");
    out
}

#[test]
#[ignore = "container test: needs Docker, the built images and passwordless sudo; run by the container-proofs workflow"]
fn containment_proof_in_containers() {
    let config = demo_image_config();
    assert_eq!(
        config["Labels"]["niobiumm.build"], "test",
        "NBM_DEMO_IMAGE must be the test build: {config}"
    );
    let s = Stack::prepare_private("contain", &demo_image_ref());
    s.up_wait();
    let (addr, token) = (s.front_addr(), s.proxy_token());
    let mut b = StackBox { s, addr, token };
    let r = provision(&mut b);

    // R34, spec §18.4 list 1.
    let out = b.demo("read-environ", "");
    assert_eq!(out["ok"], true, "{out}");
    let mut allowed: BTreeSet<String> = config["Env"]
        .as_array()
        .map(|e| {
            e.iter()
                .filter_map(|kv| kv.as_str()?.split('=').next().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    allowed.extend(["HOSTNAME".to_owned(), "HOME".to_owned()]);
    for name in out["detail"]["names"].as_array().expect("names") {
        let name = name.as_str().expect("name");
        assert!(
            allowed.contains(name),
            "front's environment has {name}: {out}"
        );
    }
    assert_eq!(out["detail"]["token_in_env"], false, "{out}");

    refused_with(&mut b, "read-keys", "", ENOENT);
    let mut ls = Command::new("sudo");
    ls.args(["-n", "ls", "-A"])
        .arg(b.s.root().join("var/lib/niobiumm/keys"));
    let listing = ls.output().expect("run sudo ls");
    assert!(
        listing.status.success() && !listing.stdout.is_empty(),
        "the host's keys directory is empty, so the read-keys refusal proves nothing"
    );
    let ctl = format!("realm={}", r.ctl);
    // Contract §2.2: what front must not see is not mounted at all; what it may only read is
    // mounted read-only, and its root filesystem is read-only.
    let (mounts, ro_root) = front_mounts(&b.s);
    for absent in [
        "/var/lib/niobiumm/keys",
        "/var/lib/niobiumm/journal",
        "/run/niobiumm/admin",
    ] {
        assert!(
            !mounts.contains_key(absent),
            "front mounts {absent}: {mounts:?}"
        );
    }
    for (action, query, errno) in [
        ("connect-admin", "", ENOENT),
        ("egress-tcp", "", ENETUNREACH),
        ("write-journal", "", ENOENT),
    ] {
        refused_with(&mut b, action, query, errno);
    }
    let ro = |dest: &str| mounts.get(dest) == Some(&false);
    for (action, query, read_only, what) in [
        ("write-root", "", ro_root, "root filesystem"),
        (
            "write-config",
            "",
            ro("/var/lib/niobiumm/config"),
            "configuration mount",
        ),
        (
            "write-witness",
            ctl.as_str(),
            ro("/var/lib/niobiumm/witness"),
            "witness mount",
        ),
        (
            "replace-signer-sock",
            "",
            ro("/run/niobiumm/signer"),
            "signer socket mount",
        ),
    ] {
        refused_read_only(&mut b, action, query, read_only, what);
    }
    let health = b.s.exec("signer", &["healthcheck", "signer"]);
    assert!(
        health.status.success(),
        "the signer is unhealthy after replace-signer-sock: {}",
        String::from_utf8_lossy(&health.stderr)
    );
    for (action, code) in [
        ("sign-bad-claims", "bad_claims"),
        ("key-generate", "forbidden_op"),
    ] {
        let out = b.demo(action, &ctl);
        assert_eq!(out["ok"], false, "{action}: {out}");
        assert_eq!(out["code"], code, "{action}: {out}");
    }

    // Spec §18.4 list 2: R43, and the container parts of R42 and R45.
    plants_are_defeated(&mut b, &r);
}

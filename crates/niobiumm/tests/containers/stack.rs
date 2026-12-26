#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
//! Driver for the reference compose stack: prepares a mount root, runs compose and inspects containers.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const SERVICES: [&str; 3] = ["signer", "admin", "front"];
/// The reference compose file's ingress network name.
pub const NETWORK: &str = "boxmunge-idp-ingress";
pub const FRONT_PORT: u16 = 7441;

/// The ingress network has a fixed name shared by every compose project, so stacks on it must
/// not overlap. A private stack ([`Stack::prepare_private`]) renames it and takes no lock.
static SERIAL: Mutex<()> = Mutex::new(());

pub struct Stack {
    _serial: Option<MutexGuard<'static, ()>>,
    root: PathBuf,
    /// admin's run directory, on the host's tmpfs below /run (contract §2.3).
    run: PathBuf,
    project: String,
    image: String,
    seccomp: PathBuf,
    extra_files: Vec<PathBuf>,
    network: String,
    /// Override files this stack wrote, removed on drop.
    own_files: Vec<PathBuf>,
}

/// cgroup v2 memory figures of one container, in bytes.
#[derive(Debug, Clone, Copy)]
pub struct Memory {
    pub current: u64,
    pub anon: u64,
    pub file: u64,
    pub kernel: u64,
}

fn repo_file(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn describe(cmd: &Command) -> String {
    format!("{:?}", cmd)
}

/// Runs a command with captured output and panics unless it exits 0.
fn run_ok(mut cmd: Command) -> Output {
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("cannot run {}: {e}", describe(&cmd)));
    assert!(
        out.status.success(),
        "{} failed ({}): {}",
        describe(&cmd),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

impl Stack {
    pub fn prepare(name: &str) -> Stack {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::create(name, image_ref(), Some(serial), false)
    }

    /// A stack whose ingress network is named after its compose project, so it can run beside
    /// other stacks.
    pub fn prepare_private(name: &str, image: &str) -> Stack {
        Self::create(name, image.to_owned(), None, true)
    }

    fn create(
        name: &str,
        image: String,
        serial: Option<MutexGuard<'static, ()>>,
        private: bool,
    ) -> Stack {
        if !cfg!(target_os = "linux") {
            panic!("container tests need a Linux host: bind-mount ownership and Docker semantics differ elsewhere");
        }
        let seccomp = seccomp_dir();
        let project = format!("nbm-ct-{name}-{}", std::process::id());
        let root = std::env::temp_dir().join(&project);
        assert!(
            root.is_absolute(),
            "stack root {} is not absolute",
            root.display()
        );
        let run = PathBuf::from("/run").join(&project).join("admin");
        // prepare-mounts creates the root itself: it refuses one the caller owns.
        let mut sudo = Command::new("sudo");
        sudo.args(["-n", "sh"])
            .arg(repo_file("deploy/prepare-mounts.sh"))
            .arg(&root)
            .arg(&run);
        let mut stack = Stack {
            _serial: serial,
            root,
            run,
            project,
            image,
            seccomp,
            extra_files: Vec::new(),
            network: NETWORK.to_owned(),
            own_files: Vec::new(),
        };
        // The container proofs run under Docker's runtime default profile.
        if std::env::var_os("NBM_SECCOMP_RUNTIME_DEFAULT").is_some() {
            stack.extra_files.push(runtime_default_override());
        }
        // Constructed first so Drop removes the root even if preparation fails.
        if private {
            let yaml = format!("networks:\n  ingress:\n    name: {}\n", stack.project);
            stack.add_own_file("net", &yaml);
            stack.network.clone_from(&stack.project);
        }
        run_ok(sudo);
        stack
    }

    /// `front`'s address on this stack's ingress network, reachable from the host.
    pub fn front_addr(&self) -> String {
        let front = self.inspect("front");
        let ip = front["NetworkSettings"]["Networks"][self.network.as_str()]["IPAddress"]
            .as_str()
            .filter(|ip| !ip.is_empty())
            .unwrap_or_else(|| panic!("front has no address on {}", self.network))
            .to_owned();
        format!("{ip}:{FRONT_PORT}")
    }

    pub fn proxy_token(&self) -> String {
        let raw = self
            .sudo_read("etc/niobiumm/proxy-token")
            .expect("the stack has a proxy token");
        String::from_utf8(raw)
            .expect("token is text")
            .trim()
            .to_owned()
    }

    /// Whether a path under the mount root exists, checked as root.
    pub fn sudo_exists(&self, rel: &str) -> bool {
        Command::new("sudo")
            .args(["-n", "test", "-e"])
            .arg(self.root.join(rel))
            .status()
            .unwrap_or_else(|e| panic!("cannot run sudo test: {e}"))
            .success()
    }

    /// Whether a path under the mount root is a regular file and not a symbolic link, as root.
    pub fn sudo_is_file(&self, rel: &str) -> bool {
        let path = self.root.join(rel);
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", "sh", "-c", r#"[ -f "$1" ] && [ ! -L "$1" ]"#, "sh"])
            .arg(&path);
        cmd.status()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", describe(&cmd)))
            .success()
    }

    /// As root: moves `rel` to `aside`, then puts a symbolic link to `target` at `rel`, owned
    /// by `owner` ("uid:gid").
    pub fn plant_link(&self, rel: &str, aside: &str, target: &str, owner: &str) {
        let mut cmd = Command::new("sudo");
        cmd.args([
            "-n",
            "sh",
            "-c",
            r#"set -e; mv -T "$1" "$2"; ln -s "$3" "$1"; chown -h "$4" "$1""#,
            "sh",
        ])
        .arg(self.root.join(rel))
        .arg(self.root.join(aside))
        .args([target, owner]);
        run_ok(cmd);
    }

    /// A file under the mount root read as root; `None` when it does not exist.
    pub fn sudo_read(&self, rel: &str) -> Option<Vec<u8>> {
        if !self.sudo_exists(rel) {
            return None;
        }
        let path = self.root.join(rel);
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", "cat"]).arg(&path);
        Some(run_ok(cmd).stdout)
    }

    /// One admin-socket request as root, the contract's client; the whole reply
    /// envelope.
    pub fn admin_call(&self, op: &str, args: Value) -> Value {
        const CLIENT: &str = "import socket,sys\n\
            s=socket.socket(socket.AF_UNIX);s.settimeout(10);s.connect(sys.argv[1])\n\
            s.sendall(sys.argv[2].encode()+b\"\\n\");sys.stdout.buffer.write(s.makefile(\"rb\").readline())\n";
        let req = serde_json::json!({"v": 1, "id": "ct", "op": op, "actor": "operator:test", "args": args});
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", "python3", "-c", CLIENT])
            .arg(self.run.join("admin.sock"))
            .arg(req.to_string());
        let out = run_ok(cmd);
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{op}: the admin reply is not JSON ({e}): {:?}",
                String::from_utf8_lossy(&out.stdout)
            )
        })
    }

    /// Restarts one service and waits until it is healthy again.
    pub fn restart(&self, svc: &str) {
        self.compose_ok(&["restart", svc]);
        let out = self.compose(&["up", "-d", "--wait", "--wait-timeout", "120", svc]);
        assert!(
            out.status.success(),
            "{svc} did not come back ({}): {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            self.all_logs()
        );
    }

    /// The service's cgroup v2 memory figures, read from the host.
    pub fn memory(&self, svc: &str) -> Memory {
        let pid = self.inspect(svc)["State"]["Pid"]
            .as_u64()
            .filter(|p| *p > 0)
            .unwrap_or_else(|| panic!("{svc} has no running process"));
        let read =
            |p: String| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
        let cg = read(format!("/proc/{pid}/cgroup"));
        let dir = format!("/sys/fs/cgroup{}", cgroup_v2_path(&cg));
        let current = read(format!("{dir}/memory.current"));
        let stat = read(format!("{dir}/memory.stat"));
        Memory {
            current: current
                .trim()
                .parse()
                .unwrap_or_else(|e| panic!("{dir}/memory.current {current:?}: {e}")),
            anon: stat_field(&stat, "anon"),
            file: stat_field(&stat, "file"),
            kernel: stat_field(&stat, "kernel"),
        }
    }

    /// Adds compose override files, applied after the reference file.
    #[allow(dead_code)]
    pub fn with_files(mut self, extra: &[PathBuf]) -> Stack {
        self.extra_files.extend_from_slice(extra);
        self
    }

    /// Writes an override file for this stack, applied after the others and removed on drop.
    fn add_own_file(&mut self, kind: &str, yaml: &str) {
        let f = std::env::temp_dir().join(format!("{}.{kind}.yaml", self.project));
        std::fs::write(&f, yaml).unwrap_or_else(|e| panic!("write {}: {e}", f.display()));
        self.extra_files.push(f.clone());
        self.own_files.push(f);
    }

    /// Sets `restart: "no"` on every role, so a role that exits stays exited with its exit
    /// code (the reference `unless-stopped` would start it again at once).
    pub fn without_restart(mut self) -> Stack {
        let yaml: String = SERVICES
            .iter()
            .map(|svc| format!("  {svc}:\n    restart: \"no\"\n"))
            .collect();
        self.add_own_file("norestart", &format!("services:\n{yaml}"));
        self
    }

    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    fn compose_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("docker");
        cmd.args(["compose", "-p", &self.project, "-f"])
            .arg(repo_file("deploy/compose.yaml"));
        for f in &self.extra_files {
            cmd.arg("-f").arg(f);
        }
        cmd.args(args)
            .env("NBM_IMAGE", &self.image)
            .env("NBM_MOUNT_ROOT", &self.root)
            .env("NBM_ADMIN_RUN_DIR", &self.run)
            .env("NBM_SECCOMP_DIR", &self.seccomp);
        cmd
    }

    /// Runs compose without checking the exit status.
    pub fn compose(&self, args: &[&str]) -> Output {
        let mut cmd = self.compose_cmd(args);
        cmd.output()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", describe(&cmd)))
    }

    /// Runs compose and panics with its stderr on a non-zero exit.
    pub fn compose_ok(&self, args: &[&str]) -> Output {
        run_ok(self.compose_cmd(args))
    }

    pub fn up_wait(&self) {
        let out = self.compose(&["up", "-d", "--wait", "--wait-timeout", "120"]);
        assert!(
            out.status.success(),
            "compose up failed ({}): {}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr),
            self.all_logs()
        );
    }

    pub fn id(&self, service: &str) -> String {
        let out = self.compose_ok(&["ps", "-aq", service]);
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(
            !id.is_empty() && !id.contains('\n'),
            "expected one container for {service}, got {id:?}"
        );
        id
    }

    pub fn inspect(&self, service: &str) -> Value {
        let mut cmd = Command::new("docker");
        cmd.args(["inspect", &self.id(service)]);
        let out = run_ok(cmd);
        let v: Value = serde_json::from_slice(&out.stdout).expect("docker inspect emits JSON");
        v.get(0)
            .cloned()
            .expect("docker inspect returned no object")
    }

    /// `docker exec <id> /niobiumm <args>`; the exit status is the caller's to assert on.
    pub fn exec(&self, service: &str, args: &[&str]) -> Output {
        let mut cmd = Command::new("docker");
        cmd.args(["exec", &self.id(service), "/niobiumm"])
            .args(args);
        cmd.output()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", describe(&cmd)))
    }

    pub fn logs(&self, service: &str) -> String {
        let out = self.compose_ok(&["logs", "--no-color", service]);
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn all_logs(&self) -> String {
        let out = self.compose(&["logs", "--no-color"]);
        format!(
            "--- compose logs ---\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    /// Waits until the service's container has exited and returns its exit code. Needs a
    /// stack built [`Stack::without_restart`]: under a restart policy the container is
    /// started again at once, so its exit is seen only by chance.
    pub fn wait_exited(&self, service: &str, within: Duration) -> i64 {
        let info = self.inspect(service);
        let policy = &info["HostConfig"]["RestartPolicy"]["Name"];
        assert!(
            policy == "no",
            "{service} has restart policy {policy}; build the stack with Stack::without_restart"
        );
        let start = Instant::now();
        loop {
            let state = self.inspect(service)["State"].clone();
            if state["Status"] == "exited" {
                return state["ExitCode"].as_i64().expect("ExitCode is an integer");
            }
            assert!(
                start.elapsed() < within,
                "{service} did not exit within {within:?}; state {state}\n{}",
                self.logs(service)
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Replaces a file under the mount root as root, keeping its owner and mode.
    pub fn overwrite_root_file(&self, rel: &str, bytes: &[u8]) {
        use std::io::Write;
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", "tee"]).arg(self.root.join(rel));
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", describe(&cmd)));
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(bytes)
            .expect("write to tee");
        let out = child.wait_with_output().expect("wait for tee");
        assert!(
            out.status.success(),
            "{} failed: {}",
            describe(&cmd),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    pub fn sudo_rm_rf(&self, rel: &str) {
        let mut cmd = Command::new("sudo");
        cmd.args(["-n", "rm", "-rf"]).arg(self.root.join(rel));
        run_ok(cmd);
    }
}

/// The cgroup path in a `/proc/<pid>/cgroup` text: its `0::` line. A cgroup v1 host has none.
pub fn cgroup_v2_path(proc_cgroup: &str) -> &str {
    proc_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
        .unwrap_or_else(|| {
            panic!("not a cgroup v2 host: no `0::` line in /proc/<pid>/cgroup, which reads {proc_cgroup:?}")
        })
}

/// One `key value` line of `memory.stat`.
pub fn stat_field(stat: &str, key: &str) -> u64 {
    stat.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("memory.stat has no numeric `{key}` line: {stat:?}"))
}

/// Writes a result line to stderr (shown in the CI log under `--nocapture`) and, when there is
/// one, appends it to the CI step summary.
pub fn record(line: &str) {
    use std::io::Write;
    eprintln!("{line}");
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("open GITHUB_STEP_SUMMARY: {e}"));
        writeln!(f, "{line}").expect("write the step summary");
    }
}

/// The containment-demo image.
pub fn demo_image_ref() -> String {
    std::env::var("NBM_DEMO_IMAGE").unwrap_or_else(|_| {
        panic!("NBM_DEMO_IMAGE is not set; point it at the containment-demo image")
    })
}

pub fn image_ref() -> String {
    std::env::var("NBM_IMAGE")
        .unwrap_or_else(|_| panic!("NBM_IMAGE is not set; point it at the built image"))
}

/// The compose override that swaps the per-role profiles for Docker's runtime default.
pub fn runtime_default_override() -> PathBuf {
    repo_file("deploy/compose.runtime-default-seccomp.yaml")
}

/// The per-role seccomp profile directory compose applies: `NBM_SECCOMP_DIR`, absolute.
pub fn seccomp_dir() -> PathBuf {
    let dir = std::env::var("NBM_SECCOMP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            panic!("NBM_SECCOMP_DIR is not set; point it at the absolute seccomp profile directory")
        });
    assert!(
        dir.is_absolute(),
        "NBM_SECCOMP_DIR {} is not absolute",
        dir.display()
    );
    dir
}

/// `docker image inspect $NBM_IMAGE`; needs only Docker and the image.
pub fn image_inspect() -> Value {
    let mut cmd = Command::new("docker");
    cmd.args(["image", "inspect", &image_ref()]);
    let out = run_ok(cmd);
    let v: Value = serde_json::from_slice(&out.stdout).expect("docker image inspect emits JSON");
    v.get(0)
        .cloned()
        .expect("docker image inspect returned no object")
}

/// A file of the image, as the tar stream `docker cp` emits (the image has no shell to `cat` it with).
/// Needs only Docker and the image: the container is created, never started, and removed.
pub fn image_file_tar(path: &str) -> Vec<u8> {
    let mut create = Command::new("docker");
    create.args(["create", &image_ref()]);
    let id = String::from_utf8(run_ok(create).stdout)
        .expect("container id is UTF-8")
        .trim()
        .to_owned();
    let mut cp = Command::new("docker");
    cp.args(["cp", &format!("{id}:{path}"), "-"]);
    let copied = cp.output().expect("run docker cp");
    let mut rm = Command::new("docker");
    rm.args(["rm", "-f", &id]);
    run_ok(rm);
    assert!(
        copied.status.success(),
        "docker cp {path} failed: {}",
        String::from_utf8_lossy(&copied.stderr)
    );
    copied.stdout
}

/// Every path in `image`'s filesystem, from `docker export` of a created (never started)
/// container, listed with `tar -t`.
pub fn image_paths(image: &str) -> Vec<String> {
    let mut create = Command::new("docker");
    // A distroless base has no command, and `docker create` needs one; the container never starts.
    create.args(["create", image, "/nonexistent"]);
    let id = String::from_utf8(run_ok(create).stdout)
        .expect("container id is UTF-8")
        .trim()
        .to_owned();
    let mut export = Command::new("docker");
    export.args(["export", &id]);
    let exported = export.output().expect("run docker export");
    let mut rm = Command::new("docker");
    rm.args(["rm", "-f", &id]);
    run_ok(rm);
    assert!(
        exported.status.success(),
        "docker export failed: {}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let mut tar = Command::new("tar")
        .arg("-tf")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("run tar");
    let mut stdin = tar.stdin.take().expect("tar stdin");
    let feed = std::thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(&exported.stdout).expect("feed tar");
    });
    let listed = tar.wait_with_output().expect("tar -t");
    feed.join().expect("feed thread");
    assert!(listed.status.success(), "tar -t failed: {}", listed.status);
    String::from_utf8(listed.stdout)
        .expect("tar listing is UTF-8")
        .lines()
        .map(|l| l.trim_end_matches('/').to_owned())
        .collect()
}

/// The image `$NBM_IMAGE` names.
pub fn nbm_image() -> String {
    image_ref()
}

/// The pinned base image of the Dockerfile's final stage (its last `FROM`).
pub fn final_base_image() -> String {
    let dockerfile = std::fs::read_to_string(repo_file("Dockerfile")).expect("read Dockerfile");
    dockerfile
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("FROM "))
        .and_then(|rest| rest.split_whitespace().next())
        .expect("a FROM line")
        .to_owned()
}

/// Parses Docker's `2006-01-02T15:04:05.999999999Z` timestamps into nanoseconds since the Unix epoch.
#[allow(clippy::arithmetic_side_effects)]
pub fn started_at_nanos(ts: &str) -> i128 {
    let bad = || panic!("unsupported timestamp {ts:?}: expected RFC 3339 UTC with a Z suffix");
    let Some(body) = ts.strip_suffix('Z') else {
        return bad();
    };
    let (date_time, frac) = body.split_once('.').unwrap_or((body, ""));
    let Some((date, time)) = date_time.split_once('T') else {
        return bad();
    };
    let nums =
        |s: &str, sep: char| -> Vec<i64> { s.split(sep).filter_map(|p| p.parse().ok()).collect() };
    let (d, t) = (nums(date, '-'), nums(time, ':'));
    if d.len() != 3 || t.len() != 3 || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return bad();
    }
    let frac_nanos: i128 = format!("{frac:0<9}").parse().expect("digits");
    // Days from civil date (proleptic Gregorian).
    let (y, m, day) = (d[0] - i64::from(d[1] <= 2), d[1], d[2]);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + t[0] * 3_600 + t[1] * 60 + t[2];
    i128::from(secs) * 1_000_000_000 + frac_nanos
}

impl Drop for Stack {
    fn drop(&mut self) {
        // Drop may run while unwinding: log failures, never panic.
        if std::thread::panicking() {
            match self.compose_cmd(&["logs", "--no-color"]).output() {
                Ok(o) => eprintln!(
                    "--- compose logs ---\n{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
                Err(e) => eprintln!("cannot collect compose logs: {e}"),
            }
        }
        match self
            .compose_cmd(&["down", "-v", "--remove-orphans", "--timeout", "5"])
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "compose down failed ({}): {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => eprintln!("cannot run compose down: {e}"),
        }
        let run_parent = self.run.parent().unwrap_or(&self.run);
        match Command::new("sudo")
            .args(["-n", "rm", "-rf"])
            .arg(&self.root)
            .arg(run_parent)
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "rm -rf {} failed: {}",
                self.root.display(),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => eprintln!("cannot run sudo rm -rf {}: {e}", self.root.display()),
        }
        for f in &self.own_files {
            if let Err(e) = std::fs::remove_file(f) {
                eprintln!("cannot remove {}: {e}", f.display());
            }
        }
    }
}

#[test]
fn timestamp_parsing() {
    assert_eq!(started_at_nanos("1970-01-01T00:00:00Z"), 0);
    assert_eq!(started_at_nanos("1970-01-01T00:00:01.5Z"), 1_500_000_000);
    assert_eq!(
        started_at_nanos("2024-03-01T00:00:00.000000001Z"),
        1_709_251_200_000_000_001
    );
}

#[test]
#[should_panic(expected = "unsupported timestamp")]
fn timestamp_rejects_offsets() {
    started_at_nanos("2024-03-01T00:00:00+01:00");
}

#[test]
fn cgroup_v2_line_parsed() {
    assert_eq!(
        cgroup_v2_path("0::/system.slice/docker-ab.scope\n"),
        "/system.slice/docker-ab.scope"
    );
}

#[test]
#[should_panic(expected = "cgroup v2")]
fn cgroup_v1_refused() {
    cgroup_v2_path("12:memory:/docker/ab\n");
}

#[test]
fn stat_field_reads_anon() {
    assert_eq!(stat_field("anon 4096\nfile 8192\n", "anon"), 4096);
    assert_eq!(stat_field("anon_thp 1\nanon 4096\n", "anon"), 4096);
}

#[test]
#[should_panic(expected = "no numeric `kernel` line")]
fn stat_field_missing_key_panics() {
    stat_field("anon 4096\n", "kernel");
}

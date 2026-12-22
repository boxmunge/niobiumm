//! Process harness: runs the real `niobiumm` binary, one child per role, on a temp root
//! with the test's own uid and gid standing in for every role's uid. Every end-to-end suite uses it.
use crate::http::{self, Req, Resp};
use crate::logscan::{self, Finding};
use crate::{assert_error_envelope, assert_schema, assert_success_envelope, SchemaKind};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const READY: Duration = Duration::from_secs(30);
const LOG_WAIT: Duration = Duration::from_secs(5);
const REPLY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Signer,
    Admin,
    Front,
}

impl Role {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Signer => "signer",
            Self::Admin => "admin",
            Self::Front => "front",
        }
    }
}

pub struct Harness {
    _dir: TempDir,
    logs: TempDir,
    pub root: PathBuf,
    pub uid: u32,
    pub gid: u32,
    bin: PathBuf,
    children: HashMap<Role, Child>,
    front_out: Option<ChildStdout>,
    /// Copies front's stdout into its log; ends when front's stdout closes.
    front_pump: Option<std::thread::JoinHandle<()>>,
    /// The port `front` bound, once it runs.
    pub front_port: Option<u16>,
    secrets: Mutex<Vec<String>>,
    /// Every role ever spawned, so a missing log of one that ran is an error.
    started: HashSet<Role>,
    scan_on_drop: bool,
}

impl Harness {
    /// An empty root with every mount directory and the proxy token, and nothing running.
    #[must_use]
    pub fn new(bin: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        // The root stays short: a unix socket path is limited to about 100 bytes.
        let root = dir.path().canonicalize().expect("canonical root");
        for d in [
            "var/lib/niobiumm/data/realms",
            "var/lib/niobiumm/config",
            "var/lib/niobiumm/journal",
            "var/lib/niobiumm/witness",
            "var/lib/niobiumm/keys",
            "var/lib/niobiumm/export",
            "run/niobiumm/signer",
            "run/niobiumm/admin",
            "etc/niobiumm",
        ] {
            std::fs::create_dir_all(root.join(d)).expect("mount dir");
        }
        std::fs::write(
            root.join("etc/niobiumm/proxy-token"),
            format!("{}\n", "ab".repeat(32)),
        )
        .expect("proxy token");
        let meta = std::fs::metadata(&root).expect("root metadata");
        Self {
            _dir: dir,
            logs: tempfile::tempdir().expect("logs dir"),
            root,
            uid: meta.uid(),
            gid: meta.gid(),
            bin: PathBuf::from(bin),
            children: HashMap::new(),
            front_out: None,
            front_pump: None,
            front_port: None,
            secrets: Mutex::new(Vec::new()),
            started: HashSet::new(),
            scan_on_drop: true,
        }
    }

    /// Starts `roles` in the order given (callers pass signer, admin, front) and waits for
    /// each to be ready.
    #[must_use]
    pub fn start(bin: &str, roles: &[Role]) -> Self {
        let mut h = Self::new(bin);
        for r in roles {
            h.spawn(*r, &[]);
        }
        h
    }

    #[must_use]
    pub fn lib(&self, rel: &str) -> PathBuf {
        self.root.join("var/lib/niobiumm").join(rel)
    }

    /// The command for `role` on this root, not yet started.
    #[must_use]
    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.bin);
        c.args(args)
            .arg("--root")
            .arg(&self.root)
            .args(["--front-uid", &self.uid.to_string()])
            .args(["--signer-uid", &self.uid.to_string()])
            .args(["--admin-uid", &self.uid.to_string()])
            .args(["--gid", &self.gid.to_string()]);
        c
    }

    /// Starts `role` with extra environment (`NBM_FAULT`, say) and waits until it answers.
    pub fn spawn(&mut self, role: Role, env: &[(&str, &str)]) {
        self.spawn_with(role, env, &[]);
        self.wait_ready(role);
    }

    /// Starts `role` with extra environment and flags, without waiting (for a start that
    /// must fail, abort or wait). Its stderr goes to [`Harness::log`].
    pub fn spawn_with(&mut self, role: Role, env: &[(&str, &str)], flags: &[&str]) {
        assert!(
            !self.children.contains_key(&role),
            "{} already runs",
            role.name()
        );
        self.started.insert(role);
        let mut c = self.command(&[role.name()]);
        c.args(flags);
        if role == Role::Front {
            c.args(["--port", "0"]).stdout(Stdio::piped());
        } else {
            c.stdout(Stdio::null());
        }
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path(role))
            .expect("log file");
        c.stderr(log);
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().expect("spawn niobiumm");
        if role == Role::Front {
            self.front_out = child.stdout.take();
        }
        self.children.insert(role, child);
    }

    /// Starts `role` with `NBM_FAULT=<point>` and waits only until it is reachable: admin's
    /// socket accepts (a readiness ping would trip `admin.before_reply`), or front has
    /// printed its `listening` line.
    pub fn spawn_armed(&mut self, role: Role, point: &str) {
        assert_ne!(role, Role::Signer, "the signer has no fault points");
        self.spawn_with(role, &[("NBM_FAULT", point)], &[]);
        if role == Role::Front {
            self.wait_ready(role);
            return;
        }
        let until = Instant::now() + READY;
        while UnixStream::connect(self.root.join("run/niobiumm/admin/admin.sock")).is_err() {
            let child = self.children.get_mut(&role).expect("spawned");
            assert!(
                child.try_wait().expect("try_wait").is_none(),
                "admin exited at start-up:\n{}",
                self.log(role)
            );
            assert!(
                Instant::now() < until,
                "admin not accepting within {READY:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Where `role`'s stderr (and, for front, stdout) goes.
    #[must_use]
    pub fn log_path(&self, role: Role) -> PathBuf {
        self.logs.path().join(format!("{}.log", role.name()))
    }

    /// Everything `role` has written to stderr, across restarts.
    #[must_use]
    pub fn log(&self, role: Role) -> String {
        std::fs::read_to_string(self.log_path(role)).unwrap_or_default()
    }

    /// Waits until `role` answers; panics if it exits first or takes over 30 s.
    pub fn wait_ready(&mut self, role: Role) {
        if role == Role::Front {
            let out = self.front_out.take().expect("front was spawned");
            let mut reader = BufReader::new(out);
            let mut line = String::new();
            reader.read_line(&mut line).expect("front's first line");
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(self.log_path(role))
                .expect("front log");
            log.write_all(line.as_bytes()).expect("log first line");
            // Keep draining stdout into the front log so the scan sees the whole JSON log
            // and front never blocks on a full pipe.
            self.front_pump = Some(std::thread::spawn(move || {
                let mut l = String::new();
                while reader.read_line(&mut l).is_ok_and(|n| n > 0) {
                    let _ = log.write_all(l.as_bytes());
                    l.clear();
                }
            }));
            // The first line is the JSON `listening` line: `msg` is `listening <ip>:<port>`.
            self.front_port = serde_json::from_str::<Value>(&line)
                .ok()
                .filter(|v| v["event"] == "listening")
                .and_then(|v| {
                    v["msg"]
                        .as_str()
                        .and_then(|m| m.rsplit(':').next())
                        .and_then(|p| p.parse().ok())
                });
            assert!(
                self.front_port.is_some(),
                "front did not report a port; log:\n{}",
                self.log(role)
            );
            return;
        }
        let until = Instant::now() + READY;
        loop {
            let child = self.children.get_mut(&role).expect("spawned");
            if let Some(st) = child.try_wait().expect("try_wait") {
                panic!(
                    "{} exited during start-up: {st}\n{}",
                    role.name(),
                    self.log(role)
                );
            }
            let ok = match role {
                Role::Signer => {
                    UnixStream::connect(self.root.join("run/niobiumm/signer/signer.sock")).is_ok()
                }
                _ => self.admin_raw("ping", json!({})).is_ok(),
            };
            if ok {
                return;
            }
            assert!(
                Instant::now() < until,
                "{} not ready within {READY:?}",
                role.name()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The process id of running `role`.
    #[must_use]
    pub fn pid(&self, role: Role) -> u32 {
        self.children.get(&role).expect("running").id()
    }

    /// Kills `role` and reaps it.
    pub fn kill(&mut self, role: Role) {
        if let Some(mut c) = self.children.remove(&role) {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Sends `role` SIGTERM, as `docker stop` does, and returns its exit status once it
    /// exits by itself (panics if it takes over 20 s).
    pub fn terminate(&mut self, role: Role) -> ExitStatus {
        let pid = self.children.get(&role).expect("running").id();
        let sent = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("run kill");
        assert!(sent.success(), "kill -TERM {pid} failed");
        self.wait_exit(role, Duration::from_secs(20))
    }

    /// Kills `role` if it runs, then starts it clean (no fault) and waits until ready.
    pub fn restart(&mut self, role: Role) {
        self.kill(role);
        self.spawn(role, &[]);
    }

    /// Waits for `role` to exit by itself (an injected abort, say) and returns its status.
    pub fn wait_exit(&mut self, role: Role, within: Duration) -> ExitStatus {
        let until = Instant::now() + within;
        loop {
            let child = self.children.get_mut(&role).expect("running");
            if let Some(st) = child.try_wait().expect("try_wait") {
                self.children.remove(&role);
                return st;
            }
            assert!(
                Instant::now() < until,
                "{} did not exit within {within:?}",
                role.name()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// One request on a fresh admin connection; the whole reply envelope.
    ///
    /// # Errors
    /// Any I/O failure, including the connection closing with no reply (admin aborted).
    pub fn admin_raw(&self, op: &str, args: Value) -> std::io::Result<Value> {
        let mut s = UnixStream::connect(self.root.join("run/niobiumm/admin/admin.sock"))?;
        s.set_read_timeout(Some(REPLY))?;
        let req = json!({"v": 1, "id": "t1", "op": op, "actor": "operator:test", "args": args});
        s.write_all(format!("{req}\n").as_bytes())?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line)?;
        if line.is_empty() {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        serde_json::from_str(&line).map_err(std::io::Error::other)
    }

    /// A successful op: the args and the reply are checked against the contract schemas;
    /// returns `result`.
    pub fn admin(&self, op: &str, args: Value) -> Value {
        if !matches!(op, "ping") {
            assert_schema(op, SchemaKind::Args, &args);
        }
        let reply = self
            .admin_raw(op, args)
            .unwrap_or_else(|e| panic!("{op}: {e}"));
        assert_success_envelope(op, &reply);
        reply["result"].clone()
    }

    /// A refused op: the reply is checked as an error envelope; returns `error`.
    #[must_use]
    pub fn admin_refused(&self, op: &str, args: Value) -> Value {
        let reply = self
            .admin_raw(op, args)
            .unwrap_or_else(|e| panic!("{op}: {e}"));
        assert_error_envelope(&reply);
        reply["error"].clone()
    }

    /// Runs `niobiumm healthcheck <role>` against this root; the exit status and its stderr.
    #[must_use]
    pub fn healthcheck(&self, role: Role) -> (bool, String) {
        let mut c = self.command(&["healthcheck", role.name()]);
        if let Some(p) = self.front_port {
            c.args(["--port", &p.to_string()]);
        }
        let mut child = c.stderr(Stdio::piped()).spawn().expect("spawn healthcheck");
        let mut err = String::new();
        child
            .stderr
            .take()
            .expect("stderr")
            .read_to_string(&mut err)
            .expect("stderr text");
        (child.wait().expect("wait").success(), err)
    }

    #[must_use]
    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Harness {
    /// Registers a secret value the test created; the log scan fails if it shows up anywhere.
    pub fn note_secret(&self, s: &str) {
        self.secrets
            .lock()
            .expect("secrets lock")
            .push(s.to_owned());
    }

    /// One raw request to `front`. Each `Set-Cookie` value the reply carries is noted as a
    /// secret (the scan ignores values under 8 characters, so a short cookie is not covered).
    #[must_use]
    pub fn send(&self, req: &Req) -> Resp {
        let port = self.front_port.expect("front is running");
        let resp = http::send(port, req);
        self.wait_logged(&resp);
        for c in resp.all("set-cookie") {
            let value = c
                .split(';')
                .next()
                .and_then(|p| p.split_once('='))
                .map(|p| p.1);
            if let Some(v) = value {
                self.note_secret(v);
            }
        }
        resp
    }

    /// Front writes the access line before the reply leaves, but a pump thread copies it into
    /// the log: wait until this reply's request id is there, so a test that reads the log, or
    /// the scan, sees the request just made. Panics after 5 s, or if the reply has no id.
    fn wait_logged(&self, resp: &Resp) {
        let id = resp
            .header("x-request-id")
            .expect("every front reply carries X-Request-Id");
        let until = Instant::now() + LOG_WAIT;
        // Wait for the access line itself: other lines for this request carry the id too.
        let served = |log: &str| {
            log.lines().any(|l| {
                serde_json::from_str::<Value>(l)
                    .is_ok_and(|v| v["event"] == "request" && v["request_id"] == id)
            })
        };
        while !served(&self.log(Role::Front)) {
            assert!(
                Instant::now() < until,
                "request {id} never reached front's log within {LOG_WAIT:?}; log:\n{}",
                self.log(Role::Front)
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Scans for secrets (spec section 14): the log of every role that was started (front's
    /// includes its stdout), the signer audit files, every journal file and every store's
    /// audit rows. A source a started role must have, and cannot be read, panics naming the
    /// path rather than being skipped.
    ///
    /// Secrets the test creates but the harness never sees in a `Set-Cookie` (challenges,
    /// codes, invites) must be passed to [`Harness::note_secret`]. Noted values shorter than
    /// 8 characters are ignored by the scan.
    #[must_use]
    pub fn scan_all(&self) -> Vec<Finding> {
        let mut texts: Vec<(String, String)> = Vec::new();
        for r in [Role::Signer, Role::Admin, Role::Front] {
            if self.started.contains(&r) {
                let path = self.log_path(r);
                let text = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| panic!("scan: log {} unreadable: {e}", path.display()));
                texts.push((format!("{} log", r.name()), text));
            }
        }
        if self.started.contains(&Role::Signer) {
            self.read_files("keys", &|n| n.starts_with("signer-audit.jsonl"), &mut texts);
        }
        if self.started.contains(&Role::Admin) {
            self.read_files("journal", &|_| true, &mut texts);
            for path in self.read_files("data/realms", &|n| n.ends_with(".sqlite"), &mut Vec::new())
            {
                let name = path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                texts.push((format!("audit of {name}"), audit_text(&path)));
            }
        }
        let secrets = self.secrets.lock().expect("secrets lock").clone();
        logscan::scan(&texts, &secrets)
    }

    /// Reads each file of `lib/<rel>` that `keep` accepts into `texts` (the directory must
    /// be readable); returns their paths.
    fn read_files(
        &self,
        rel: &str,
        keep: &dyn Fn(&str) -> bool,
        texts: &mut Vec<(String, String)>,
    ) -> Vec<PathBuf> {
        let dir = self.lib(rel);
        let rd = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("scan: directory {} unreadable: {e}", dir.display()));
        let mut paths = Vec::new();
        for e in rd {
            let e = e.unwrap_or_else(|e| panic!("scan: entry in {}: {e}", dir.display()));
            let name = e.file_name().to_string_lossy().into_owned();
            if !keep(&name) {
                continue;
            }
            let path = e.path();
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("scan: {} unreadable: {e}", path.display()));
            texts.push((
                format!("{rel}/{name}"),
                String::from_utf8_lossy(&bytes).into_owned(),
            ));
            paths.push(path);
        }
        paths
    }

    /// Turns off the scan in `Drop`, for tests of the scan itself that plant secrets.
    pub fn disarm_scan(&mut self) {
        self.scan_on_drop = false;
    }
}

/// Every text column of every audit row in one store, joined.
fn audit_text(path: &std::path::Path) -> String {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap_or_else(|e| panic!("open {} read-only: {e}", path.display()));
    let mut stmt = conn
        .prepare(
            "SELECT coalesce(actor_kind,'') || ' ' || coalesce(actor_id,'') || ' ' || event || ' ' || \
             coalesce(target,'') || ' ' || coalesce(source_ip,'') || ' ' || coalesce(request_id,'') || ' ' || details \
             FROM audit ORDER BY seq",
        )
        .expect("prepare audit read");
    let rows: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .expect("query audit")
        .collect::<Result<_, _>>()
        .expect("audit rows");
    rows.join("\n")
}

impl Drop for Harness {
    fn drop(&mut self) {
        for c in self.children.values_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        // The pump ends when front's stdout closes; the scan needs everything it copied.
        if let Some(pump) = self.front_pump.take() {
            let _ = pump.join();
        }
        if self.scan_on_drop && !std::thread::panicking() {
            let findings = self.scan_all();
            assert!(
                findings.is_empty(),
                "secrets leaked into logs or audit: {findings:#?}"
            );
        }
    }
}

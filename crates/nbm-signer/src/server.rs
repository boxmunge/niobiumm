//! The socket server: caller identification, op dispatch, one line in, one line out.
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nbm_jws::sign_compact;
use nbm_proto::{SignerCode, SignerRequest, SignerResponse, IDLE_CLOSE, STOP_GRACE};
use nbm_types::{canonical_json, Clock, ErrorCode, NbmError};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use crate::audit::{AuditLog, Signature, SWEEP_EVERY_SECS};
use crate::audit_files::Policy;
use crate::claims::{self, wire};
use crate::keys::KeyStore;
use crate::limits::{self, Connections, Limits, MAX_LINE};
use crate::refusal_log::RefusalLog;
use crate::{SignerConfig, SignerError};

type SharedClock = Arc<dyn Clock + Send + Sync>;

struct State {
    keys: KeyStore,
    limits: Limits,
    refusals: RefusalLog,
    audit: AuditLog,
    clock: SharedClock,
    front_uid: u32,
    admin_uid: u32,
    /// The signer's own uid (the owner of its socket): its container's `healthcheck` pings
    /// as this uid and may do nothing else.
    own_uid: u32,
}

#[derive(Clone, Copy)]
struct Caller {
    uid: u32,
    front: bool,
    admin: bool,
    own: bool,
}

impl Caller {
    /// The connection share this caller uses; `None` for a uid the signer doesn't know.
    fn share(self) -> Option<limits::Share> {
        if self.front {
            Some(limits::Share::Front)
        } else if self.admin {
            Some(limits::Share::Admin)
        } else if self.own {
            Some(limits::Share::Own)
        } else {
            None
        }
    }
}

pub struct Server {
    listener: UnixListener,
    state: Arc<Mutex<State>>,
    conns: Arc<Connections>,
    idle: Duration,
}

fn io_fail(what: &str, path: &Path, e: &io::Error) -> NbmError {
    NbmError::io(
        what,
        path,
        e,
        "check the signer socket directory and its permissions",
    )
}

/// Removes a stale socket; refuses anything else sitting at the path.
fn clear_socket_path(path: &Path) -> Result<(), NbmError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            fs::remove_file(path).map_err(|e| io_fail("cannot remove stale socket", path, &e))
        }
        Ok(_) => Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{} exists and is not a socket", path.display()),
            "remove or move that file; the signer will not overwrite it",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_fail("cannot inspect", path, &e)),
    }
}

impl Server {
    /// Validates the config, opens the key store and binds the socket.
    ///
    /// # Errors
    /// Any reason the signer must refuse to start.
    pub fn bind_with_clock(cfg: SignerConfig, clock: SharedClock) -> Result<Self, NbmError> {
        cfg.validate()?;
        let sock: PathBuf = cfg.root.join("run/niobiumm/signer/signer.sock");
        let keys_dir = cfg.root.join("var/lib/niobiumm/keys");
        let parent = sock.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(parent).map_err(|e| io_fail("cannot create", parent, &e))?;
        let keys = KeyStore::open(&keys_dir)?;
        clear_socket_path(&sock)?;
        let listener = std::os::unix::net::UnixListener::bind(&sock)
            .map_err(|e| io_fail("cannot bind", &sock, &e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| io_fail("cannot configure", &sock, &e))?;
        match std::os::unix::fs::chown(&sock, None, Some(cfg.gid)) {
            Ok(()) => {}
            // Tests do not run in the shared group; production must.
            #[cfg(feature = "test-hooks")]
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "signer: test-hooks: cannot chgrp {} to {}: {e}",
                    sock.display(),
                    cfg.gid
                );
            }
            Err(e) => {
                return Err(io_fail(
                    &format!("cannot set group {} on", cfg.gid),
                    &sock,
                    &e,
                ))
            }
        }
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o660))
            .map_err(|e| io_fail("cannot chmod", &sock, &e))?;
        let listener =
            UnixListener::from_std(listener).map_err(|e| io_fail("cannot register", &sock, &e))?;
        let state = State {
            keys,
            limits: Limits::default(),
            refusals: RefusalLog::default(),
            audit: AuditLog::open(
                keys_dir.join("signer-audit.jsonl"),
                Policy::DEFAULT,
                clock.now(),
            )
            .map_err(|e| {
                NbmError::new(
                    ErrorCode::Internal,
                    None,
                    format!("cannot open the signer audit: {e}"),
                    "Check that this path is a regular file the signer can read and write, on the keys volume, then start the signer again.",
                )
            })?,
            clock,
            front_uid: cfg.front_uid,
            admin_uid: cfg.admin_uid,
            own_uid: fs::metadata(&sock)
                .map_err(|e| io_fail("cannot inspect", &sock, &e))?
                .uid(),
        };
        Ok(Self {
            listener,
            state: Arc::new(Mutex::new(state)),
            conns: Arc::new(Connections::default()),
            idle: IDLE_CLOSE,
        })
    }

    /// Shortens the idle-connection timeout. Test builds only.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_idle_timeout(mut self, idle: Duration) -> Self {
        self.idle = idle;
        self
    }

    /// Accepts connections forever.
    pub async fn serve(self) {
        self.serve_until(std::future::pending()).await;
    }

    /// Accepts connections until `shutdown` resolves, then stops accepting, lets every
    /// connection finish the request it is serving (for up to [`STOP_GRACE`]) and returns.
    pub async fn serve_until(self, shutdown: impl std::future::Future<Output = ()>) {
        let Self {
            listener,
            state,
            conns,
            idle,
        } = self;
        let (stop, stopped) = watch::channel(false);
        let (live, mut all_ended) = mpsc::channel::<()>(1);
        let mut shutdown = std::pin::pin!(shutdown);
        // Audit windows close on time even when no signature arrives to close them.
        let mut sweep = tokio::time::interval(Duration::from_secs(SWEEP_EVERY_SECS.unsigned_abs()));
        // Held counts a signature deferred are written soon even when no signature follows;
        // ticking twice a gap keeps the wait within one gap.
        let mut held = tokio::time::interval(crate::audit_held::WRITE_TICK);
        held.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut held_failing = false;
        loop {
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                _ = held.tick() => {
                    // Logged when it starts and stops failing, not on every tick.
                    match lock(&state).audit.save_held() {
                        Err(e) if !held_failing => {
                            eprintln!("signer: audit: cannot write the held counts: {e}");
                            held_failing = true;
                        }
                        Ok(()) if held_failing => {
                            eprintln!("signer: audit: the held counts are written again");
                            held_failing = false;
                        }
                        _ => {}
                    }
                    continue;
                }
                _ = sweep.tick() => {
                    let mut s = lock(&state);
                    let now = s.clock.now();
                    if let Err(e) = s.audit.sweep(now) {
                        eprintln!("signer: audit: cannot write the audit log: {e}");
                    }
                    continue;
                }
                a = listener.accept() => a,
            };
            match accepted {
                Ok((stream, _)) => {
                    let drain = Drain {
                        stop: stopped.clone(),
                        _live: live.clone(),
                    };
                    tokio::spawn(connection(
                        stream,
                        state.clone(),
                        conns.clone(),
                        idle,
                        drain,
                    ));
                }
                Err(e) => {
                    eprintln!("signer: accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        drop(listener);
        eprintln!("signer: shutting down; finishing requests in flight");
        // A send fails only when no connection is listening, which is fine.
        let _ = stop.send(true);
        drop(live);
        // `recv` returns `None` once every connection has dropped its `_live` sender.
        if timeout(STOP_GRACE, all_ended.recv()).await.is_err() {
            eprintln!(
                "signer: requests still running after {}s; stopping anyway",
                STOP_GRACE.as_secs()
            );
        }
        // Counts still open would otherwise be lost with the process.
        let mut s = lock(&state);
        let now = s.clock.now();
        s.audit.flush(now);
    }
}

/// A connection's view of shutdown: `stop` turns true when the signer stops accepting, and
/// the connection holds `_live` until it ends, so the server can wait for every one.
struct Drain {
    stop: watch::Receiver<bool>,
    _live: mpsc::Sender<()>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    // The lock is never held across an await and handlers do not panic; a
    // poisoned lock means state may be inconsistent, so stop (fail loudly).
    #[allow(clippy::expect_used)]
    state.lock().expect("signer state lock poisoned")
}

enum Line {
    Eof,
    Ready,
    TooLong,
}

async fn read_line(r: &mut BufReader<UnixStream>, buf: &mut Vec<u8>) -> io::Result<Line> {
    buf.clear();
    let limit = u64::try_from(MAX_LINE.saturating_add(1)).unwrap_or(u64::MAX);
    let n = (&mut *r).take(limit).read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(Line::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        return Ok(Line::Ready);
    }
    // No newline: either the cap was hit, or the peer closed mid-line.
    Ok(if buf.len() > MAX_LINE {
        Line::TooLong
    } else {
        Line::Eof
    })
}

async fn send(w: &mut BufReader<UnixStream>, resp: SignerResponse) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| {
        br#"{"ok":false,"error":{"code":"internal","message":"cannot encode response"}}"#.to_vec()
    });
    bytes.push(b'\n');
    w.get_mut().write_all(&bytes).await
}

fn err_resp(e: SignerError) -> SignerResponse {
    SignerResponse::Err {
        code: e.code,
        message: e.message,
    }
}

async fn connection(
    stream: UnixStream,
    state: Arc<Mutex<State>>,
    conns: Arc<Connections>,
    idle: Duration,
    mut drain: Drain,
) {
    let uid = match stream.peer_cred() {
        Ok(c) => c.uid(),
        Err(e) => {
            eprintln!("signer: cannot read peer credentials: {e}");
            return;
        }
    };
    let caller = {
        let s = lock(&state);
        Caller {
            uid,
            front: uid == s.front_uid,
            admin: uid == s.admin_uid,
            own: uid == s.own_uid,
        }
    };
    let mut conn = BufReader::new(stream);
    // Nothing is read from a caller the signer doesn't know, or one over its share.
    let Some(share) = caller.share() else {
        let e = SignerError::new(
            SignerCode::UnknownCaller,
            format!("uid {uid} is not a known caller"),
        );
        let _ = send(&mut conn, err_resp(e)).await;
        return;
    };
    let Some(_permit) = conns.admit(share) else {
        let e = SignerError::new(
            SignerCode::Throttled,
            format!(
                "uid {uid} already has {} connections open",
                Connections::most(share)
            ),
        );
        let _ = send(&mut conn, err_resp(e)).await;
        return;
    };
    let mut buf = Vec::new();
    loop {
        // Shutdown ends the wait for a request; one already read is answered below.
        let read = tokio::select! {
            r = timeout(idle, read_line(&mut conn, &mut buf)) => r,
            _ = drain.stop.wait_for(|stopping| *stopping) => return,
        };
        let line = match read {
            Ok(Ok(Line::Ready)) => Line::Ready,
            Ok(Ok(Line::TooLong)) => Line::TooLong,
            Ok(Ok(Line::Eof)) => return,
            Ok(Err(e)) => {
                eprintln!("signer: read failed: {e}");
                return;
            }
            Err(_) => {
                eprintln!("signer: closing idle connection from uid {uid}");
                return;
            }
        };
        if matches!(line, Line::TooLong) {
            let e = SignerError::new(
                SignerCode::TooLarge,
                format!("a request line is at most {MAX_LINE} bytes"),
            );
            let _ = send(&mut conn, err_resp(e)).await;
            return;
        }
        let resp = match handle_line(&state, caller, &buf) {
            Ok(v) => SignerResponse::Ok(v),
            Err(e) => err_resp(e),
        };
        // A long line's buffer is not kept while the connection waits for the next one.
        if buf.capacity() > 4096 {
            buf = Vec::new();
        }
        if let Err(e) = send(&mut conn, resp).await {
            eprintln!("signer: write failed: {e}");
            return;
        }
    }
}

fn handle_line(state: &Mutex<State>, caller: Caller, line: &[u8]) -> Result<Value, SignerError> {
    let req: SignerRequest = serde_json::from_slice(line).map_err(|e| {
        SignerError::new(
            SignerCode::BadRequest,
            format!("not a valid signer request: {e}"),
        )
    })?;
    let allowed = match &req {
        SignerRequest::Sign { .. } => caller.front,
        SignerRequest::Ping {} => true,
        _ => caller.admin,
    };
    if !allowed {
        return Err(SignerError::new(
            SignerCode::ForbiddenOp,
            format!("uid {} may not use this op", caller.uid),
        ));
    }
    let mut s = lock(state);
    dispatch(&mut s, caller, req)
}

fn kid_json(jwk: &nbm_jws::PublicJwk) -> Result<Value, SignerError> {
    serde_json::to_value(jwk).map_err(|e| SignerError::internal(e.to_string()))
}

fn dispatch(s: &mut State, caller: Caller, req: SignerRequest) -> Result<Value, SignerError> {
    let now = s.clock.now();
    match req {
        SignerRequest::Ping {} => Ok(json!({
            "throttled": s.limits.throttled(now),
            "audit_counts_only": s.audit.counts_only(now),
            "throttled_realms": s.limits.throttled_realms(now).iter().map(ToString::to_string).collect::<Vec<_>>(),
        })),
        SignerRequest::Sign {
            realm_id,
            kind,
            claims,
        } => {
            let (issuer, key) = s.keys.signing(&realm_id)?;
            let checked = claims::validate(kind, &claims, issuer, now)?;
            if !s.limits.allow(realm_id, &checked.aud, now) {
                if let Some(line) = s.refusals.note(realm_id, &checked.aud, now) {
                    eprintln!("{line}");
                }
                return Err(SignerError::new(
                    SignerCode::Throttled,
                    "signing rate limit exceeded",
                ));
            }
            let kid = key.public_jwk().kid;
            let token = sign_compact(key, claims::typ(kind), &canonical_json(&claims));
            let sig = Signature {
                realm_id: realm_id.to_string(),
                kind: wire(kind),
                sub: checked.sub,
                aud: checked.aud,
                kid,
                caller_uid: caller.uid,
                jti: checked.jti,
            };
            s.audit
                .record(now, &sig)
                .map_err(|e| SignerError::internal(format!("cannot write the audit log: {e}")))?;
            Ok(json!({"token": token}))
        }
        SignerRequest::KeyGenerate { realm_id } => {
            let jwk = s.keys.generate(&realm_id, &mut rand::rng())?;
            Ok(json!({"kid": jwk.kid, "public_jwk": kid_json(&jwk)?}))
        }
        SignerRequest::KeyActivate { realm_id, kid } => {
            s.keys.activate(&realm_id, &kid)?;
            Ok(json!({}))
        }
        SignerRequest::KeyDelete { realm_id, kids } => {
            s.keys.delete(&realm_id, &kids)?;
            Ok(json!({}))
        }
        SignerRequest::KeyKeepOnly { realm_id, kids } => {
            s.keys.keep_only(&realm_id, &kids)?;
            Ok(json!({}))
        }
        SignerRequest::KeyList { realm_id } => {
            let keys = s
                .keys
                .list(&realm_id)?
                .iter()
                .map(|(jwk, active)| {
                    Ok(json!({"kid": jwk.kid, "public_jwk": kid_json(jwk)?, "active": active}))
                })
                .collect::<Result<Vec<_>, SignerError>>()?;
            Ok(json!({"keys": keys}))
        }
        SignerRequest::RealmRegister { realm_id, issuer } => {
            s.keys.register(realm_id, &issuer)?;
            Ok(json!({}))
        }
        SignerRequest::RealmDrop { realm_id } => {
            s.keys.drop_realm(&realm_id)?;
            s.limits.forget_realm(&realm_id);
            s.refusals.forget_realm(&realm_id);
            Ok(json!({}))
        }
    }
}

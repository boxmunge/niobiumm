//! The admin socket: binding, framing (contract §6.1) and one task per connection.
use crate::ctx::{Ctx, RealmTable, SignerHandle};
use crate::envelope::{parse_request, refusal};
use crate::locks::RealmLocks;
use crate::ops::dispatch;
use crate::paths::Paths;
use crate::recover::RecoveryReport;
use crate::shared_dir::SharedDir;
use crate::{fault_point, AdminConfig};
use nbm_store::Pool;
use nbm_types::{Clock, ErrorCode, NbmError, SystemClock};
use serde_json::Value;
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{unix::OwnedWriteHalf, UnixListener, UnixStream};

/// The longest request line, without its newline (contract §6.1).
pub const MAX_LINE: usize = 524_288;
/// How long to keep reading a refused oversize request so the refusal reaches the client.
const DRAIN: Duration = Duration::from_secs(1);

pub struct Server {
    listener: UnixListener,
    ctx: Arc<Ctx>,
    idle: Duration,
    tick: Duration,
    flush_poll: Duration,
    recovery: RecoveryReport,
    /// The start-up work running in the background, in a start that serves first.
    start_up: Option<tokio::task::JoinHandle<()>>,
}

pub(crate) fn io_fail(what: &str, path: &std::path::Path, e: &std::io::Error) -> NbmError {
    NbmError::io(
        what,
        path,
        e,
        "Check the run directory is mounted and writable by admin.",
    )
}

fn clock() -> Result<Arc<dyn Clock + Send + Sync>, NbmError> {
    #[cfg(feature = "test-hooks")]
    if let Ok(v) = std::env::var("NBM_TEST_CLOCK_OFFSET") {
        let secs = v.parse().map_err(|_| {
            NbmError::invalid(
                "NBM_TEST_CLOCK_OFFSET is not an integer",
                "set whole seconds",
            )
        })?;
        return Ok(Arc::new(nbm_types::OffsetClock::new(secs)));
    }
    Ok(Arc::new(SystemClock))
}

/// Removes a stale socket; refuses to touch anything else at the path.
fn clear_socket_path(path: &std::path::Path) -> Result<(), NbmError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| io_fail("cannot remove stale socket", path, &e))
        }
        Ok(_) => Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{} exists and is not a socket", path.display()),
            "Remove or move that file; admin will not overwrite it.",
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_fail("cannot inspect", path, &e)),
    }
}

/// The group `front` and `admin` share (contract §2.2).
const SHARED_GID: u32 = 64100;

/// Refuses an existing marker directory whose mode isn't 2770 or (outside tests, which
/// don't run in the shared group) whose group isn't the shared one.
fn check_marker_dir(dir: &std::path::Path, m: &std::fs::Metadata) -> Result<(), NbmError> {
    use std::os::unix::fs::MetadataExt;
    let mode = m.permissions().mode() & 0o7777;
    let group_ok = cfg!(feature = "test-hooks") || m.gid() == SHARED_GID;
    if mode == 0o2770 && group_ok {
        return Ok(());
    }
    Err(NbmError::new(
        ErrorCode::Internal,
        None,
        format!(
            "{} has mode {mode:o} and group {}; it must be mode 2770 in group {SHARED_GID}",
            dir.display(),
            m.gid()
        ),
        "Run chgrp 64100 and chmod 2770 on that directory (or remove it so admin recreates it), then start admin again.",
    ))
}

/// Makes sure `data/outbox-pending/` exists, where `front` touches its flush markers: a
/// missing directory is created at mode 2770 in the shared group, so `front` can add
/// markers and each one inherits the group. An existing directory must already have that
/// mode and group: admin never quietly serves with a marker directory `front` can't use.
///
/// # Errors
/// `internal` when the path is something other than a directory, an existing directory has
/// another mode or group, or the directory can't be created, put in the shared group or
/// given its mode.
fn ensure_outbox_pending(paths: &Paths) -> Result<(), NbmError> {
    let dir = paths.outbox_pending_dir();
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => return check_marker_dir(&dir, &m),
        Ok(_) => {
            return Err(NbmError::new(
                ErrorCode::Internal,
                None,
                format!("{} exists and is not a directory", dir.display()),
                "Remove or move that file; admin creates the marker directory there.",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_fail("cannot inspect", &dir, &e)),
    }
    create_shared_dir(&dir, 0o2770)
}

/// Makes sure `data/realms/` exists, is admin's and has the sticky bit, and gives `data/` the
/// sticky bit too. `front` can then add files in both, but can't remove, rename or replace
/// one of admin's: not the store directory or the marker directory in `data/`, and not a
/// store in `data/realms/`, which is what lets admin open a store by its path. A fresh mount
/// root has only `data` (contract §2.3), and `realm.apply` creates each store in
/// `data/realms/`, so a missing store directory is created at 3770 in the shared group;
/// an existing one only gains the sticky bit, since a restore may have placed stores in it.
///
/// # Errors
/// `internal` when either path is something other than a directory of admin's, or can't
/// be created or given its mode.
fn ensure_stores_dir(paths: &Paths) -> Result<(), NbmError> {
    for dir in [paths.data_dir(), paths.stores_dir()] {
        match SharedDir::open(&dir) {
            Ok(Some(d)) => d
                .ensure_sticky()
                .map_err(|e| io_fail("cannot chmod", &dir, &e))?,
            Ok(None) => create_shared_dir(&dir, 0o3770)?,
            Err(e) => {
                return Err(NbmError::new(
                    ErrorCode::Internal,
                    None,
                    format!("{e}"),
                    "Give that path back to admin as a directory (owner 64103, group 64100, mode 3770), then start admin again.",
                ))
            }
        }
    }
    Ok(())
}

/// Creates `dir` at `mode` in the shared group. The group and mode are set through a
/// handle opened without following a link (see [`SharedDir::create`]).
fn create_shared_dir(dir: &std::path::Path, mode: rustix::fs::RawMode) -> Result<(), NbmError> {
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io_fail("cannot create", parent, &e))?;
    }
    let d = SharedDir::create(dir).map_err(|e| io_fail("cannot create", dir, &e))?;
    match d.set_group(SHARED_GID) {
        Ok(()) => {}
        // Tests do not run in the shared group; production must.
        #[cfg(feature = "test-hooks")]
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!(
                "admin: test-hooks: cannot chgrp {} to {SHARED_GID}: {e}",
                dir.display()
            );
        }
        Err(e) => {
            return Err(io_fail(
                &format!("cannot set group {SHARED_GID} on"),
                dir,
                &e,
            ))
        }
    }
    // Set explicitly: mkdir's mode is cut by the umask and may drop the setgid bit.
    d.set_mode(mode)
        .map_err(|e| io_fail("cannot chmod", dir, &e))
}

impl Server {
    /// Opens the realm set, connects to the signer (retrying for 30 s), finishes every
    /// interrupted operation, flushes every realm, and only then binds the socket at mode
    /// 0600 (spec §2.6).
    ///
    /// # Errors
    /// Any reason admin must refuse to start, each naming the path.
    pub async fn bind(cfg: AdminConfig) -> Result<Self, NbmError> {
        Self::bind_unless(cfg, std::future::pending())
            .await?
            .ok_or_else(|| {
                NbmError::new(
                    ErrorCode::Internal,
                    None,
                    "admin start-up stopped with no stop requested",
                    "report this as a bug",
                )
            })
    }

    /// As [`Server::bind`], but `None` when `stop` resolves before the socket is bound: while
    /// admin waits for the signer, or during the start-up work on the stores, which the next
    /// start does again.
    ///
    /// # Errors
    /// As [`Server::bind`].
    pub async fn bind_unless(
        cfg: AdminConfig,
        stop: impl Future<Output = ()>,
    ) -> Result<Option<Self>, NbmError> {
        let root = std::fs::canonicalize(&cfg.root)
            .map_err(|e| io_fail("cannot resolve", &cfg.root, &e))?;
        let paths = Paths::new(root);
        ensure_outbox_pending(&paths)?;
        ensure_stores_dir(&paths)?;
        crate::to_wal::clear(&paths)?;
        let realms = RealmTable::load(&paths)?;
        let live = realms.all().0.keys().map(ToString::to_string).collect();
        crate::shared_dir::remove_left_placeholders(&paths, &live);
        let mut stop = std::pin::pin!(stop);
        let signer = tokio::select! {
            s = SignerHandle::connect(paths.clone(), cfg.signer_uid, cfg.signer_window) => s?,
            () = stop.as_mut() => return Ok(None),
        };
        let ctx = Arc::new(Ctx {
            config_lock: tokio::sync::Mutex::new(()),
            paths,
            signer,
            clock: clock()?,
            realms,
            locks: RealmLocks::default(),
            pool: Pool::new(),
            starting: crate::startup::Starting::default(),
            parked: crate::recover::Parked::default(),
            exports: crate::export_watch::Exports::default(),
        });
        let swept = crate::export_file::sweep_partials(&ctx.paths.export_dir())?;
        if swept > 0 {
            eprintln!("admin: removed {swept} partial export file(s)");
        }
        let mut serve_first = crate::startup::begin(&ctx).await?;
        let recovery = if serve_first {
            eprintln!(
                "admin: the last start-up ended before admin was serving; this one serves first and finishes recovery and the flush afterwards"
            );
            RecoveryReport::default()
        } else {
            // A stop is not an interrupted start-up: it ends the work where it is, and the
            // next start does it again.
            // The note is marked `stopping` before anything else, so a kill that lands while
            // the work winds down charges no realm.
            let report = tokio::select! {
                r = crate::startup::work(&ctx) => Some(r),
                () = stop.as_mut() => {
                    ctx.starting.stop(&ctx.paths);
                    None
                }
            };
            let Some(report) = report else {
                crate::startup::wind_down(&ctx).await;
                crate::start_note::clear(&ctx.paths);
                eprintln!("admin: stopped during start-up; the next start finishes its work on the stores");
                return Ok(None);
            };
            match report {
                Ok(report) => {
                    crate::start_note::clear(&ctx.paths);
                    report
                }
                // A failed run doesn't end admin: it serves, every realm `starting`, and runs
                // the work again until it succeeds (`health` says why it failed).
                Err(e) => {
                    eprintln!(
                        "admin: start-up work on the stores failed; admin serves and runs it again: {} ({})",
                        e.message, e.fix
                    );
                    serve_first = true;
                    RecoveryReport::default()
                }
            }
        };
        let sock = ctx.paths.admin_sock();
        if let Some(dir) = sock.parent() {
            std::fs::create_dir_all(dir).map_err(|e| io_fail("cannot create", dir, &e))?;
        }
        clear_socket_path(&sock)?;
        let listener = UnixListener::bind(&sock).map_err(|e| io_fail("cannot bind", &sock, &e))?;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io_fail("cannot chmod", &sock, &e))?;
        let start_up = serve_first.then(|| crate::startup::spawn_in_background(&ctx));
        Ok(Some(Self {
            listener,
            ctx,
            idle: cfg.idle,
            tick: cfg.tick,
            flush_poll: cfg.flush_poll,
            recovery,
            start_up,
        }))
    }

    /// What start-up recovery did.
    #[must_use]
    pub fn recovery(&self) -> &RecoveryReport {
        &self.recovery
    }

    #[must_use]
    pub fn ctx(&self) -> Arc<Ctx> {
        Arc::clone(&self.ctx)
    }

    /// Accepts connections forever.
    ///
    /// # Errors
    /// `internal` if the listener fails.
    pub async fn serve(self) -> Result<(), NbmError> {
        self.serve_until(std::future::pending()).await
    }

    /// Accepts connections until `shutdown` resolves, then runs one final, bounded flush of
    /// every realm's staged events (the same flush as the poll's), so an event staged in the
    /// last seconds before the containers stop reaches the journal.
    ///
    /// # Errors
    /// `internal` if the listener fails, or if the final flush fails or times out.
    pub async fn serve_until(mut self, shutdown: impl Future<Output = ()>) -> Result<(), NbmError> {
        let start_up = self.start_up.take();
        // The poll, the tick and recovery's retry start once start-up work is done, so while
        // the start-up note names a realm's step nothing else works on the stores.
        let mut background = Vec::new();
        let accept = self.accept_loop();
        tokio::pin!(accept, shutdown);
        let cut_short = loop {
            tokio::select! {
                r = &mut accept => return r,
                () = &mut shutdown => {
                    // First of all, so a kill that lands while the work winds down charges
                    // no realm.
                    let on = self.ctx.starting.is_on();
                    if on {
                        self.ctx.starting.stop(&self.ctx.paths);
                    }
                    // Running exports stop at their next step and remove their partial files.
                    self.ctx.exports.stop();
                    break on;
                }
                () = self.ctx.starting.wait_done(), if background.is_empty() => {
                    background = vec![
                        crate::flusher::spawn_flusher(Arc::clone(&self.ctx), self.flush_poll),
                        crate::tick::spawn_tick(Arc::clone(&self.ctx), self.tick),
                        crate::tick::spawn_recovery_retry(
                            Arc::clone(&self.ctx),
                            crate::tick::RECOVERY_RETRY_EVERY,
                        ),
                    ];
                }
            }
        };
        // Stop the poll and the tick so nothing new starts; the final flush takes each
        // realm's lock behind whatever is running.
        for task in &background {
            task.abort();
        }
        // Start-up work that had finished leaves nothing to wait for. Work the stop cut short
        // ends before anything else, so nothing writes the note again; the note stays
        // `stopping` through the final flush, which opens the stores too, so an end there
        // charges no realm and keeps the count this start carried. The next start does the
        // work before it serves.
        if let Some(work) = start_up.filter(|_| cut_short) {
            work.abort();
            let _ = work.await;
            crate::startup::wind_down(&self.ctx).await;
        }
        if !self
            .ctx
            .exports
            .wait_idle(crate::export_watch::STOP_WAIT)
            .await
        {
            eprintln!(
                "admin: an export.snapshot still runs after {} s; start-up removes its partial file",
                crate::export_watch::STOP_WAIT.as_secs()
            );
        }
        eprintln!("admin: shutting down; flushing staged events");
        #[cfg(feature = "test-hooks")]
        crate::startup::test_hold(&self.ctx.paths, "final-flush").await;
        let flushed = final_flush(&self.ctx).await;
        if cut_short {
            crate::start_note::clear(&self.ctx.paths);
        }
        flushed
    }

    async fn accept_loop(&self) -> Result<(), NbmError> {
        loop {
            let (stream, _) = self.listener.accept().await.map_err(|e| {
                NbmError::new(
                    ErrorCode::Internal,
                    None,
                    format!("accepting on the admin socket failed: {e}"),
                    "Restart admin.",
                )
            })?;
            tokio::spawn(connection(Arc::clone(&self.ctx), stream, self.idle));
        }
    }
}

async fn final_flush(ctx: &Ctx) -> Result<(), NbmError> {
    use crate::shutdown_flush::{shutdown_flush, PER_REALM, TOTAL};
    let missed = shutdown_flush(ctx, PER_REALM, TOTAL).await;
    if missed.is_empty() {
        return Ok(());
    }
    let names: Vec<String> = missed.iter().map(|(id, _)| id.to_string()).collect();
    Err(NbmError::new(
        ErrorCode::Internal,
        None,
        format!(
            "The final journal flush did not complete for {}; their staged events may be unjournaled.",
            names.join(", ")
        ),
        "Check the admin log above, then restart admin; the start-up flush journals what is staged.",
    ))
}

enum Frame {
    Line(Vec<u8>),
    TooLarge,
    Closed,
}

/// Reads one request line, bounded by `MAX_LINE` and the idle timeout.
async fn read_frame(r: &mut BufReader<tokio::net::unix::OwnedReadHalf>, idle: Duration) -> Frame {
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_LINE)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let read = tokio::time::timeout(idle, r.take(limit).read_until(b'\n', &mut buf)).await;
    match read {
        Ok(Ok(n)) if n > 0 => {}
        // Idle for too long, a read error, or the peer closed: nothing more to answer.
        _ => return Frame::Closed,
    }
    if buf.pop() == Some(b'\n') {
        return Frame::Line(buf);
    }
    // No newline: the peer closed mid-line, or the line is longer than the limit.
    if buf.len().saturating_add(1) >= usize::try_from(limit).unwrap_or(usize::MAX) {
        Frame::TooLarge
    } else {
        Frame::Closed
    }
}

async fn write_line(w: &mut OwnedWriteHalf, body: &Value) -> bool {
    let mut line = body.to_string().into_bytes();
    line.push(b'\n');
    fault_point!("admin.before_reply");
    w.write_all(&line).await.is_ok()
}

async fn connection(ctx: Arc<Ctx>, stream: UnixStream, idle: Duration) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    loop {
        let line = match read_frame(&mut read, idle).await {
            Frame::Line(l) => l,
            Frame::Closed => return,
            Frame::TooLarge => {
                let e = NbmError::new(
                    ErrorCode::RequestTooLarge,
                    None,
                    format!("The request line is longer than {MAX_LINE} bytes."),
                    "Send smaller requests.",
                );
                write_line(&mut write, &refusal(None, &e)).await;
                let _ = write.shutdown().await;
                // Let the client finish sending so closing doesn't reset the connection
                // before it has read the refusal.
                let _ =
                    tokio::time::timeout(DRAIN, tokio::io::copy(&mut read, &mut tokio::io::sink()))
                        .await;
                return;
            }
        };
        // The op runs in its own task: a client that disconnects mid-op can't cancel it.
        let task_ctx = Arc::clone(&ctx);
        let reply = tokio::spawn(async move {
            match parse_request(&line) {
                Ok(req) => dispatch(&task_ctx, req).await,
                Err(r) => refusal(r.id.as_deref(), &r.error),
            }
        })
        .await;
        let body = reply.unwrap_or_else(|e| {
            let err = NbmError::new(
                ErrorCode::Internal,
                None,
                format!("The operation failed unexpectedly ({e}); nothing was changed."),
                "Report this as a bug.",
            );
            refusal(None, &crate::envelope::with_reference(err))
        });
        if !write_line(&mut write, &body).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_shared_dir_replaced_by_a_symlink_is_refused_and_its_target_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let p = std::fs::canonicalize(d.path()).unwrap();
        let other = p.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&other, p.join("shared")).unwrap();
        assert!(create_shared_dir(&p.join("shared"), 0o2770).is_err());
        let mode = std::fs::metadata(&other).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);
    }

    #[test]
    fn a_shared_dir_is_created_at_2770() {
        let d = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(d.path()).unwrap().join("a/shared");
        create_shared_dir(&dir, 0o2770).unwrap();
        let m = std::fs::symlink_metadata(&dir).unwrap();
        assert!(m.is_dir());
        assert_eq!(m.permissions().mode() & 0o7777, 0o2770);
    }
}

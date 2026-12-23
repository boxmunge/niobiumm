//! The journal flusher (spec §4.3 "When admin flushes"): every 2 seconds it lists
//! `data/outbox-pending/` and flushes the realm of each marker it finds. It opens no store
//! to poll, and deletes a marker before flushing so a touch during the flush isn't lost.
use crate::ctx::Ctx;
use crate::flush::{flush_realm, log_flush};
use nbm_types::RealmId;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// How often the marker directory is listed.
pub const POLL_EVERY: Duration = Duration::from_secs(2);
/// An ignored marker name is logged at most this often (seconds).
const LOG_EVERY_SECS: i64 = 60;

/// Most names remembered; beyond that, one summary line a minute stands for the rest.
const MAX_NAMES: usize = 256;

/// When each ignored marker name was last logged, bounded so `front` can't grow it.
#[derive(Default)]
pub struct MarkerLog {
    names: HashMap<String, i64>,
    overflow_at: Option<i64>,
}

/// What to log for an ignored marker.
#[derive(Debug, PartialEq, Eq)]
enum Logged {
    Name,
    TooMany,
    Nothing,
}

impl MarkerLog {
    fn should_log(&mut self, name: &str, now: i64) -> Logged {
        if let Some(at) = self.names.get(name) {
            if now.saturating_sub(*at) < LOG_EVERY_SECS {
                return Logged::Nothing;
            }
        } else if self.names.len() >= MAX_NAMES {
            self.names
                .retain(|_, at| now.saturating_sub(*at) < LOG_EVERY_SECS);
            if self.names.len() >= MAX_NAMES {
                return match self.overflow_at {
                    Some(at) if now.saturating_sub(at) < LOG_EVERY_SECS => Logged::Nothing,
                    _ => {
                        self.overflow_at = Some(now);
                        Logged::TooMany
                    }
                };
            }
        }
        self.names.insert(name.to_owned(), now);
        Logged::Name
    }
}

/// What one poll did.
#[derive(Debug, Default)]
pub struct PollReport {
    /// Realms whose marker was found and whose flush was attempted.
    pub flushed: Vec<RealmId>,
    /// Marker names that match no known realm (deleted, and logged).
    pub ignored: Vec<String>,
}

/// Lists the marker directory: a missing directory is an empty one.
fn markers(dir: &std::path::Path) -> Vec<String> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            eprintln!("admin: cannot list {}: {e}", dir.display());
            Vec::new()
        }
    }
}

fn delete_marker(dir: &std::path::Path, name: &str) {
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!(
            "admin: cannot delete the marker {}: {e}",
            dir.join(name).display()
        ),
    }
}

/// One poll: flushes the realm of every marker, and deletes (and logs) every marker that
/// isn't a known realm's.
pub async fn poll_markers(ctx: &Ctx, log: &mut MarkerLog) -> PollReport {
    let dir = ctx.paths.outbox_pending_dir();
    let d = dir.clone();
    let names = ctx.pool.run(move || markers(&d)).await;
    let (known, too_new) = ctx.realms.all();
    let mut report = PollReport::default();
    for name in names {
        let id = RealmId::parse(&name)
            .ok()
            .filter(|id| known.contains_key(id));
        if let Some(id) = id {
            // The evidence that rows wait outlives the marker (see `unflushed`).
            let p = ctx.paths.clone();
            if let Err(e) = ctx.pool.run(move || crate::unflushed::mark(&p, &id)).await {
                eprintln!("admin: {id}'s marker is kept: {} ({})", e.message, e.fix);
                continue;
            }
        }
        let d = dir.clone();
        let n = name.clone();
        ctx.pool.run(move || delete_marker(&d, &n)).await;
        let Some(id) = id else {
            match log.should_log(&name, ctx.clock.now()) {
                Logged::Name => eprintln!(
                    "admin: the marker {} names no known realm; ignored",
                    dir.join(&name).display()
                ),
                Logged::TooMany => {
                    eprintln!(
                        "admin: too many unknown markers in {}; ignoring them quietly",
                        dir.display()
                    );
                }
                Logged::Nothing => {}
            }
            report.ignored.push(name);
            continue;
        };
        if too_new {
            eprintln!("admin: the instance journal is too new; the flush of {id} is skipped");
            continue;
        }
        log_flush(id, flush_realm(ctx, id).await);
        report.flushed.push(id);
    }
    report
}

/// Polls forever.
pub fn spawn_flusher(ctx: Arc<Ctx>, every: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut log = MarkerLog::default();
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            poll_markers(&ctx, &mut log).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_logged_once_a_minute() {
        let mut log = MarkerLog::default();
        assert_eq!(log.should_log("x", 1000), Logged::Name);
        assert_eq!(log.should_log("x", 1059), Logged::Nothing);
        assert_eq!(log.should_log("y", 1001), Logged::Name);
        assert_eq!(log.should_log("x", 1060), Logged::Name);
    }

    #[test]
    fn the_log_is_bounded_with_one_summary_line_a_minute() {
        let mut log = MarkerLog::default();
        for i in 0..MAX_NAMES {
            assert_eq!(log.should_log(&format!("n{i}"), 1000), Logged::Name);
        }
        assert_eq!(log.should_log("extra", 1001), Logged::TooMany);
        assert_eq!(log.should_log("extra2", 1002), Logged::Nothing);
        assert_eq!(log.names.len(), MAX_NAMES);
        // A minute on, old entries age out and names are logged again.
        assert_eq!(log.should_log("extra3", 1061), Logged::Name);
    }
}

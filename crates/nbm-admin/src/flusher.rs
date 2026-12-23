//! The journal flusher (spec §4.3 "When admin flushes"): every 2 seconds it lists
//! `data/outbox-pending/` and flushes the realm of each marker it finds. It opens no store
//! to poll, and deletes a marker before flushing so a touch during the flush isn't lost.
//! The directory is shared with `front`, so it is read through a checked handle, at most
//! [`MAX_PER_POLL`] entries a poll, and names are logged as one escaped, bounded line.
use crate::ctx::Ctx;
use crate::flush::{flush_realm, log_flush};
use crate::shared_dir::SharedDir;
use nbm_types::logtext::bytes_one_line;
use nbm_types::RealmId;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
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
    dir_at: Option<i64>,
    /// Known realms whose marker was kept, by when that was last logged. Only known realms
    /// are entered, so admin's own realm set bounds it.
    kept_at: HashMap<RealmId, i64>,
}

/// What to log for an ignored marker.
#[derive(Debug, PartialEq, Eq)]
enum Logged {
    Name,
    TooMany,
    Nothing,
}

impl MarkerLog {
    /// Whether to log that the marker directory itself was not read (once a minute).
    fn should_log_dir(&mut self, now: i64) -> bool {
        match self.dir_at {
            Some(at) if now.saturating_sub(at) < LOG_EVERY_SECS => false,
            _ => {
                self.dir_at = Some(now);
                true
            }
        }
    }

    /// Whether to log that `id`'s marker is kept (once a minute per realm).
    fn should_log_kept(&mut self, id: RealmId, now: i64) -> bool {
        match self.kept_at.get(&id) {
            Some(at) if now.saturating_sub(*at) < LOG_EVERY_SECS => false,
            _ => {
                self.kept_at.insert(id, now);
                true
            }
        }
    }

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
    /// Marker names that match no known realm (deleted, and logged), as logged.
    pub ignored: Vec<String>,
    /// The listing stopped at [`MAX_PER_POLL`]; the rest waits for the next poll.
    pub more: bool,
    /// Why the marker directory was not read at all.
    pub refused: Option<String>,
}

/// The most marker entries one poll looks at.
pub const MAX_PER_POLL: usize = 256;
/// How much of a marker name is logged.
const NAME_MAX: usize = 80;

/// One poll's work on the marker directory: every listed entry is removed, whatever it
/// is, except a known realm's whose record could not be written.
#[derive(Default)]
struct Scan {
    markers: Vec<(String, Option<RealmId>)>,
    failed: Vec<(String, std::io::Error)>,
    /// Known realms whose `unflushed` record could not be written: their marker is kept.
    kept: Vec<(RealmId, nbm_types::NbmError)>,
    more: bool,
}

/// Lists and removes up to [`MAX_PER_POLL`] entries of the marker directory through a
/// checked handle (see [`SharedDir`]): a missing directory is an empty one. A known
/// realm's marker is removed only after its `unflushed` record is durable (see
/// `unflushed`); if that fails, the marker stays for the next poll. When more entries are
/// there than were listed, each known realm's marker is also looked up by name, so other
/// entries never delay a known realm's flush.
fn scan(
    paths: &crate::paths::Paths,
    known: &std::collections::BTreeSet<RealmId>,
) -> std::io::Result<Scan> {
    let Some(d) = SharedDir::open(&paths.outbox_pending_dir())? else {
        return Ok(Scan::default());
    };
    let listing = d.list(MAX_PER_POLL)?;
    let mut scan = Scan {
        more: listing.more,
        ..Scan::default()
    };
    let mut found = std::collections::BTreeSet::new();
    for name in listing.names {
        let id = name.to_str().ok().and_then(|n| RealmId::parse(n).ok());
        if let Some(id) = id.filter(|id| known.contains(id)) {
            found.insert(id);
        }
        take(paths, known, &d, &name, &mut scan);
    }
    if scan.more {
        for id in known.difference(&found) {
            let name = CString::new(id.to_string()).map_err(std::io::Error::other)?;
            if d.contains(&name)? {
                take(paths, known, &d, &name, &mut scan);
            }
        }
    }
    Ok(scan)
}

/// Removes one marker entry, after recording a known realm's `unflushed` evidence.
fn take(
    paths: &crate::paths::Paths,
    known: &std::collections::BTreeSet<RealmId>,
    d: &SharedDir,
    name: &CStr,
    scan: &mut Scan,
) {
    let id = name.to_str().ok().and_then(|n| RealmId::parse(n).ok());
    let shown = bytes_one_line(name.to_bytes(), NAME_MAX);
    if let Some(id) = id.filter(|id| known.contains(id)) {
        if let Err(e) = crate::unflushed::mark(paths, &id) {
            scan.kept.push((id, e));
            return;
        }
    }
    if let Err(e) = d.remove(name) {
        scan.failed.push((shown.clone(), e));
    }
    scan.markers.push((shown, id));
}

/// One poll: records and deletes every marker, flushes the realm of each known realm's,
/// and logs (at most once a minute per name) the rest and any marker it could not delete.
pub async fn poll_markers(ctx: &Ctx, log: &mut MarkerLog) -> PollReport {
    let dir = ctx.paths.outbox_pending_dir();
    let mut report = PollReport::default();
    let now = ctx.clock.now();
    let (known, too_new) = ctx.realms.all();
    let ids: std::collections::BTreeSet<RealmId> = known.keys().copied().collect();
    let p = ctx.paths.clone();
    let scan = match ctx.pool.run(move || scan(&p, &ids)).await {
        Ok(s) => s,
        Err(e) => {
            if log.should_log_dir(now) {
                eprintln!("admin: the marker directory is not read: {e}");
            }
            report.refused = Some(e.to_string());
            return report;
        }
    };
    report.more = scan.more;
    for (id, e) in &scan.kept {
        if log.should_log_kept(*id, now) {
            eprintln!("admin: {id}'s marker is kept: {} ({})", e.message, e.fix);
        }
    }
    for (name, e) in &scan.failed {
        if log.should_log(name, now) == Logged::Name {
            eprintln!(
                "admin: cannot delete the marker {name} in {}: {e}",
                dir.display()
            );
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for (name, id) in scan.markers {
        let Some(id) = id.filter(|id| known.contains_key(id)) else {
            match log.should_log(&name, now) {
                Logged::Name => eprintln!(
                    "admin: the marker {name} in {} names no known realm; ignored",
                    dir.display()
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
        if !seen.insert(id) {
            continue;
        }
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
            let paths = ctx.paths.clone();
            ctx.pool.run(move || crate::space::poll(&paths)).await;
            poll_markers(&ctx, &mut log).await;
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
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
    fn a_kept_marker_is_logged_once_a_minute_per_realm() {
        let mut log = MarkerLog::default();
        let (a, b) = (
            RealmId::parse("rlm_01jf0000000000000000000001").unwrap(),
            RealmId::parse("rlm_01jf0000000000000000000002").unwrap(),
        );
        assert!(log.should_log_kept(a, 1000));
        assert!(!log.should_log_kept(a, 1059));
        assert!(log.should_log_kept(b, 1001));
        assert!(log.should_log_kept(a, 1060));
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

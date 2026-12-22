//! One JSON object per line on stdout, with a rate-limited variant for noisy conditions.
#[cfg(any(test, feature = "test-hooks"))]
use nbm_types::SystemClock;
use nbm_types::{Clock, RealmSlug, Ulid};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// Seconds between two coalesced lines for one key.
const COALESCE_WINDOW: i64 = 60;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warn,
    Error,
}

/// A log line under construction. Only the fields that were set are written.
#[derive(Debug, Clone)]
pub struct Line {
    level: Level,
    event: &'static str,
    msg: String,
    request_id: Option<Ulid>,
    realm: Option<String>,
    route: Option<Cow<'static, str>>,
    status: Option<u16>,
    ms: Option<u64>,
    ip: Option<IpAddr>,
    limit: Option<&'static str>,
}

impl Line {
    pub fn new(level: Level, event: &'static str, msg: impl Into<String>) -> Self {
        Self {
            level,
            event,
            msg: msg.into(),
            request_id: None,
            realm: None,
            route: None,
            status: None,
            ms: None,
            ip: None,
            limit: None,
        }
    }
    #[must_use]
    pub fn request_id(mut self, id: Ulid) -> Self {
        self.request_id = Some(id);
        self
    }
    #[must_use]
    pub fn realm(mut self, slug: &RealmSlug) -> Self {
        self.realm = Some(slug.as_str().to_owned());
        self
    }
    #[must_use]
    pub fn route(mut self, route: impl Into<Cow<'static, str>>) -> Self {
        self.route = Some(route.into());
        self
    }
    #[must_use]
    pub fn status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
    #[must_use]
    pub fn ms(mut self, ms: u64) -> Self {
        self.ms = Some(ms);
        self
    }
    #[must_use]
    pub fn ip(mut self, ip: IpAddr) -> Self {
        self.ip = Some(ip);
        self
    }
    /// The realm setting that was reached, by its key name.
    #[must_use]
    pub fn limit(mut self, key: &'static str) -> Self {
        self.limit = Some(key);
        self
    }
}

#[derive(Serialize)]
struct Record<'a> {
    ts: String,
    level: Level,
    role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<Ulid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    realm: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<&'static str>,
    event: &'a str,
    msg: &'a str,
}

enum Sink {
    Stdout,
    #[cfg(any(test, feature = "test-hooks"))]
    Captured(Arc<Mutex<Vec<String>>>),
}

struct Inner {
    clock: Arc<dyn Clock + Send + Sync>,
    sink: Sink,
    /// key -> (time of the last emitted line, lines suppressed since).
    coalesce: Mutex<HashMap<String, (i64, u64)>>,
    /// Serialises writes so lines never interleave.
    out: Mutex<()>,
}

#[derive(Clone)]
pub struct Logger(Arc<Inner>);

/// The lines a capturing logger has written.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone)]
pub struct Captured(Arc<Mutex<Vec<String>>>);

#[cfg(any(test, feature = "test-hooks"))]
impl Captured {
    /// # Panics
    /// If a captured line is not JSON, which would be a logger bug.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn lines(&self) -> Vec<serde_json::Value> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|l| serde_json::from_str(l).expect("the logger writes JSON"))
            .collect()
    }
}

impl Logger {
    /// A logger that writes to the returned handle, stamped by the system clock.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn capture() -> (Self, Captured) {
        Self::capture_with(Arc::new(SystemClock))
    }

    /// A capturing logger on a caller-supplied clock.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn capture_with(clock: Arc<dyn Clock + Send + Sync>) -> (Self, Captured) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            Self::build(clock, Sink::Captured(Arc::clone(&buf))),
            Captured(buf),
        )
    }

    /// A stdout logger on a caller-supplied clock.
    #[must_use]
    pub fn stdout_with(clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self::build(clock, Sink::Stdout)
    }

    fn build(clock: Arc<dyn Clock + Send + Sync>, sink: Sink) -> Self {
        Self(Arc::new(Inner {
            clock,
            sink,
            coalesce: Mutex::new(HashMap::new()),
            out: Mutex::new(()),
        }))
    }

    pub fn emit(&self, line: Line) {
        let now = self.0.clock.now();
        let ts = rfc3339(now).unwrap_or_else(|| {
            self.emit_coalesced(
                "clock_out_of_range",
                Line::new(
                    Level::Error,
                    "clock_out_of_range",
                    format!("the clock reads {now}, outside the years 1970 to 9999; lines are stamped `invalid time`"),
                ),
            );
            "invalid time".to_owned()
        });
        let rec = Record {
            ts,
            level: line.level,
            role: "front",
            request_id: line.request_id,
            realm: line.realm.as_deref(),
            route: line.route.as_deref(),
            status: line.status,
            ms: line.ms,
            ip: line.ip,
            limit: line.limit,
            event: line.event,
            msg: &line.msg,
        };
        let text = match serde_json::to_string(&rec) {
            Ok(t) => t,
            Err(_) => {
                // Record holds only strings and numbers, so this is a logger bug; say so.
                let _ = writeln!(
                    std::io::stderr().lock(),
                    r#"{{"level":"error","role":"front","event":"log_failed","msg":"a log line could not be serialised"}}"#
                );
                return;
            }
        };
        let _guard = self.0.out.lock().unwrap_or_else(PoisonError::into_inner);
        match &self.0.sink {
            Sink::Stdout => {
                // A closed stdout leaves nowhere to report the failure.
                let _ = writeln!(std::io::stdout().lock(), "{text}");
            }
            #[cfg(any(test, feature = "test-hooks"))]
            Sink::Captured(buf) => buf
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(text),
        }
    }

    /// At most one line per `key` per 60 s. The next line after a quiet spell carries the
    /// number of lines that were dropped.
    pub fn emit_coalesced(&self, key: &str, mut line: Line) {
        let now = self.0.clock.now();
        {
            let mut map = self
                .0
                .coalesce
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = map.entry(key.to_owned()).or_insert((i64::MIN, 0));
            let open = entry.0 == i64::MIN || now.saturating_sub(entry.0) >= COALESCE_WINDOW;
            if !open {
                entry.1 = entry.1.saturating_add(1);
                return;
            }
            if entry.1 > 0 {
                line.msg = format!("{} ({} similar suppressed)", line.msg, entry.1);
            }
            *entry = (now, 0);
        }
        self.emit(line);
    }
}

/// RFC 3339 UTC to the second; `None` outside the years 1970 to 9999.
#[allow(clippy::arithmetic_side_effects)] // bounded by the range check in `civil`
pub(crate) fn rfc3339(secs: i64) -> Option<String> {
    let (year, month, day) = civil(secs)?;
    let rem = secs.rem_euclid(86_400);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    ))
}

/// The UTC calendar date `(year, month, day)` of `secs`; `None` outside the years 1970 to 9999.
#[allow(clippy::arithmetic_side_effects, clippy::as_conversions)] // bounded by the range check
pub(crate) fn civil(secs: i64) -> Option<(i64, u32, u32)> {
    if !(0..=253_402_300_799).contains(&secs) {
        return None;
    }
    let days = secs.div_euclid(86_400);
    // Civil-from-days (Howard Hinnant), days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some((year, month, day))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct TestClock(AtomicI64);
    impl Clock for TestClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn full_line() -> Line {
        Line::new(Level::Warn, "test_event", "hello")
            .request_id("01arz3ndektsv4rrffq69g5fav".parse().unwrap())
            .realm(&RealmSlug::parse("shop").unwrap())
            .route("token")
            .status(503)
            .ms(7)
            .ip("192.0.2.1".parse().unwrap())
    }

    #[test]
    fn line_has_only_spec_fields() {
        let (log, cap) = Logger::capture();
        log.emit(full_line());
        let lines = cap.lines();
        assert_eq!(lines.len(), 1);
        let obj = lines[0].as_object().unwrap();
        let allowed = [
            "ts",
            "level",
            "role",
            "request_id",
            "realm",
            "route",
            "status",
            "ms",
            "ip",
            "event",
            "msg",
        ];
        assert_eq!(obj.len(), allowed.len());
        for k in obj.keys() {
            assert!(allowed.contains(&k.as_str()), "unexpected key {k}");
        }
        assert_eq!(obj["role"], "front");
        assert_eq!(obj["level"], "warn");
        let ts = obj["ts"].as_str().unwrap();
        let b = ts.as_bytes();
        assert_eq!(b.len(), 20);
        assert!(ts.ends_with('Z') && b[4] == b'-' && b[10] == b'T' && b[13] == b':');
        assert!(ts
            .bytes()
            .enumerate()
            .all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || c.is_ascii_digit()));
    }

    #[test]
    fn unset_fields_are_absent() {
        let (log, cap) = Logger::capture();
        log.emit(Line::new(Level::Info, "e", "m"));
        let lines = cap.lines();
        let keys: Vec<_> = lines[0].as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys.len(), 5, "{keys:?}");
    }

    #[test]
    fn timestamp_formats_known_instants() {
        assert_eq!(rfc3339(0).as_deref(), Some("1970-01-01T00:00:00Z"));
        assert_eq!(rfc3339(-1), None);
        assert_eq!(rfc3339(253_402_300_800), None);
        assert_eq!(
            rfc3339(951_782_400).as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
        assert_eq!(
            rfc3339(1_766_140_800).as_deref(),
            Some("2025-12-19T10:40:00Z")
        );
    }

    #[test]
    fn coalesced_emits_once_per_window() {
        let clock = Arc::new(TestClock(AtomicI64::new(1_000_000)));
        let (log, cap) = Logger::capture_with(clock.clone());
        for _ in 0..100 {
            log.emit_coalesced("k", Line::new(Level::Error, "e", "broken"));
        }
        assert_eq!(cap.lines().len(), 1);
        assert_eq!(cap.lines()[0]["msg"], "broken");
        clock.0.store(1_000_059, Ordering::SeqCst);
        log.emit_coalesced("k", Line::new(Level::Error, "e", "broken"));
        assert_eq!(cap.lines().len(), 1, "still inside the window at +59 s");
        clock.0.store(1_000_060, Ordering::SeqCst);
        log.emit_coalesced("k", Line::new(Level::Error, "e", "broken"));
        let lines = cap.lines();
        assert_eq!(lines.len(), 2, "the window ends at exactly +60 s");
        assert!(lines[1]["msg"]
            .as_str()
            .unwrap()
            .ends_with("(100 similar suppressed)"));
        clock.0.store(1_000_120, Ordering::SeqCst);
        log.emit_coalesced("k", Line::new(Level::Error, "e", "broken"));
        let lines = cap.lines();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2]["msg"], "broken", "the count resets after a line");
        log.emit_coalesced("other", Line::new(Level::Error, "e", "x"));
        assert_eq!(cap.lines().len(), 4);
    }

    #[test]
    fn out_of_range_clock_is_reported_once() {
        let clock = Arc::new(TestClock(AtomicI64::new(-1)));
        let (log, cap) = Logger::capture_with(clock);
        for _ in 0..3 {
            log.emit(Line::new(Level::Info, "x", "m"));
        }
        let lines = cap.lines();
        let reports = lines
            .iter()
            .filter(|l| l["event"] == "clock_out_of_range")
            .count();
        assert_eq!(reports, 1);
        assert_eq!(lines.len(), 4, "three lines and one report");
        assert!(lines.iter().all(|l| l["ts"] == "invalid time"));
    }
}

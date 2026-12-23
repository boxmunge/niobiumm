//! The signer audit's files (spec §2.4): the current file and numbered older generations
//! (`.1` newest). Retention is by time, not by volume: a generation is discarded only once its
//! newest record is older than the retention window, and when the size budget is reached
//! inside that window a write is refused instead of discarding records. The last
//! [`RESERVED_GENERATIONS`] files of the budget are reserved: per-signature detail stops
//! short of them, so the compact count lines written instead always have room.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// One file's size cap.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Most older generations kept beside the current file (the size budget).
pub const MAX_GENERATIONS: u32 = 63;
/// No record younger than this is ever discarded.
pub const RETAIN_SECS: i64 = 7 * 86_400;
/// Generations only [`Share::Reserved`] writes may rotate into (70 MiB of the 640 MiB).
pub const RESERVED_GENERATIONS: u32 = 7;

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub max_bytes: u64,
    pub max_generations: u32,
    /// How many of `max_generations` only [`Share::Reserved`] writes may use.
    pub reserved_generations: u32,
    pub retain_secs: i64,
}

impl Policy {
    pub const DEFAULT: Self = Self {
        max_bytes: MAX_BYTES,
        max_generations: MAX_GENERATIONS,
        reserved_generations: RESERVED_GENERATIONS,
        retain_secs: RETAIN_SECS,
    };
}

/// Which part of the budget a write may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Share {
    /// Per-signature lines: every generation but the reserved ones.
    Detail,
    /// Count lines and the audit's own notes: the whole budget.
    Reserved,
}

#[derive(Debug)]
pub enum AuditError {
    Io(io::Error),
    /// The budget is used up by records inside the retention window; writes resume at `until`.
    Full {
        until: i64,
    },
}

impl From<io::Error> for AuditError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Full { until } => write!(
                f,
                "the audit is at its size budget with records inside its retention window \
                 (room frees at {until})"
            ),
        }
    }
}

/// A generation's span: first and newest `at`, and its record count.
struct Span {
    first: i64,
    last: i64,
    lines: usize,
}

fn at_of(line: &str, path: &Path) -> io::Result<i64> {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|v| v.get("at").and_then(Value::as_i64))
        .ok_or_else(|| {
            io::Error::other(format!(
                "{} holds a record without a readable `at`",
                path.display()
            ))
        })
}

fn span(path: &Path) -> io::Result<Span> {
    let text = fs::read_to_string(path)?;
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let first = lines
        .next()
        .ok_or_else(|| io::Error::other(format!("{} is empty", path.display())))?;
    let last = text.lines().rfind(|l| !l.is_empty()).unwrap_or(first);
    Ok(Span {
        first: at_of(first, path)?,
        last: at_of(last, path)?,
        lines: text.lines().filter(|l| !l.is_empty()).count(),
    })
}

pub struct Files {
    path: PathBuf,
    policy: Policy,
    /// While set, the share is full until this time: its writes are refused without
    /// touching disk.
    detail_full_until: Option<i64>,
    reserved_full_until: Option<i64>,
    /// Generations on disk, counted on first use and kept up to date by this writer.
    generations: Option<u32>,
}

impl Files {
    pub fn new(path: PathBuf, policy: Policy) -> Self {
        Self {
            path,
            policy,
            detail_full_until: None,
            reserved_full_until: None,
            generations: None,
        }
    }

    pub(crate) fn generation(&self, n: u32) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    }

    fn full_until(&self, share: Share) -> Option<i64> {
        match share {
            Share::Detail => self.detail_full_until,
            Share::Reserved => self.reserved_full_until,
        }
    }

    /// Whether `share`'s writes are refused at `now` because its part of the budget is full.
    pub fn refusing(&self, share: Share, now: i64) -> bool {
        self.full_until(share).is_some_and(|u| now < u)
    }

    /// `Full` while `share`'s part of the budget is used up at `now`, without touching disk.
    pub fn check_room(&self, share: Share, now: i64) -> Result<(), AuditError> {
        match self.full_until(share) {
            Some(until) if now < until => Err(AuditError::Full { until }),
            _ => Ok(()),
        }
    }

    /// Appends `bytes` (one or more whole lines), rotating first if the file would pass its cap.
    /// A [`Share::Detail`] write is refused whenever the current file is one of the reserved
    /// ones, which is decided from the files on disk, so a restart does not reopen them.
    pub fn append(&mut self, now: i64, share: Share, bytes: &[u8]) -> Result<(), AuditError> {
        self.check_room(share, now)?;
        if share == Share::Detail && self.generations_now() > self.limit(Share::Detail) {
            let k = self.prune(now)?;
            if k > self.limit(Share::Detail) {
                return Err(self.refuse(share, k)?);
            }
        }
        let size = match fs::metadata(&self.path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        let projected = size.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if size > 0 && projected > self.policy.max_bytes {
            self.rotate(now, share)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        f.write_all(bytes)?;
        f.sync_data()?;
        Ok(())
    }

    /// The number of consecutive generations on disk, `.1` upwards.
    fn count_generations(&self) -> u32 {
        (1..=self.policy.max_generations.saturating_add(1))
            .take_while(|n| self.generation(*n).exists())
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    fn generations_now(&mut self) -> u32 {
        match self.generations {
            Some(k) => k,
            None => {
                let k = self.count_generations();
                self.generations = Some(k);
                k
            }
        }
    }

    /// How many generations `share` may leave behind it when it rotates.
    fn limit(&self, share: Share) -> u32 {
        match share {
            Share::Detail => self
                .policy
                .max_generations
                .saturating_sub(self.policy.reserved_generations),
            Share::Reserved => self.policy.max_generations,
        }
    }

    /// Discards, oldest first, every generation whose newest record has left the retention
    /// window. Returns how many generations are left.
    fn prune(&mut self, now: i64) -> Result<u32, AuditError> {
        let floor = now.saturating_sub(self.policy.retain_secs);
        let mut k = self.generations_now();
        while k > 0 {
            let old = self.generation(k);
            let s = span(&old)?;
            if s.last >= floor {
                break;
            }
            eprintln!(
                "signer: audit: discarding {}: {} records from {} to {}, past the {}-second retention",
                old.display(),
                s.lines,
                s.first,
                s.last,
                self.policy.retain_secs
            );
            fs::remove_file(&old)?;
            k = k.saturating_sub(1);
            self.generations = Some(k);
        }
        Ok(k)
    }

    /// Marks `share` full until the oldest of the `k` generations ages out, and says so.
    fn refuse(&mut self, share: Share, k: u32) -> Result<AuditError, AuditError> {
        let s = span(&self.generation(k))?;
        let until = s
            .last
            .saturating_add(self.policy.retain_secs)
            .saturating_add(1);
        let what = match share {
            Share::Detail => {
                self.detail_full_until = Some(until);
                "per-signature detail is paused and signatures are counted instead \
                 (signing continues)"
            }
            Share::Reserved => {
                self.reserved_full_until = Some(until);
                "the reserved files are full too: counts are held and written once there is \
                 room (signing continues)"
            }
        };
        eprintln!(
            "signer: audit: {} files are full and the oldest has records until {}, inside \
             the {}-second retention; {what} until {until}",
            k.saturating_add(1),
            s.last,
            self.policy.retain_secs
        );
        Ok(AuditError::Full { until })
    }

    fn rotate(&mut self, now: i64, share: Share) -> Result<(), AuditError> {
        let k = self.prune(now)?;
        if k >= self.limit(share) {
            return Err(self.refuse(share, k)?);
        }
        // Room for detail is room for everything.
        if share == Share::Detail {
            self.detail_full_until = None;
        }
        self.reserved_full_until = None;
        // Counted again from disk if a rename below fails part way.
        self.generations = None;
        for n in (1..=k).rev() {
            fs::rename(self.generation(n), self.generation(n.saturating_add(1)))?;
        }
        fs::rename(&self.path, self.generation(1))?;
        self.generations = Some(k.saturating_add(1));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_bytes: 70,
        max_generations: 3,
        reserved_generations: 0,
        retain_secs: 1_000,
    };
    const D: Share = Share::Detail;

    fn line(at: i64) -> Vec<u8> {
        format!("{{\"at\":{at},\"pad\":\"xxxxxxxxxxxxxxx\"}}\n").into_bytes()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn records_inside_the_retention_window_are_never_discarded() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Files::new(d.path().join("a.jsonl"), POLICY);
        // Two lines per file: the current file and three generations hold eight lines.
        for at in 0..8 {
            f.append(at, D, &line(at)).unwrap();
        }
        assert_eq!(
            names(d.path()),
            ["a.jsonl", "a.jsonl.1", "a.jsonl.2", "a.jsonl.3"]
        );
        let refused = f.append(8, D, &line(8));
        assert!(
            matches!(refused, Err(AuditError::Full { until: 1_002 })),
            "{refused:?}"
        );
        assert!(f.refusing(D, 1_001));
        assert_eq!(span(&f.generation(3)).unwrap().first, 0);
        // Nothing on disk changed, and the refusal holds without reading the files again.
        fs::write(f.generation(3), "not json\n").unwrap();
        assert!(matches!(
            f.append(1_001, D, &line(1_001)),
            Err(AuditError::Full { .. })
        ));
    }

    #[test]
    fn generations_past_the_retention_window_make_room() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Files::new(d.path().join("a.jsonl"), POLICY);
        for at in 0..8 {
            f.append(at, D, &line(at)).unwrap();
        }
        // At 1_004 the two oldest generations (newest records 1 and 3) are past the window.
        f.append(1_004, D, &line(1_004)).unwrap();
        assert!(!f.refusing(D, 1_004));
        assert_eq!(names(d.path()), ["a.jsonl", "a.jsonl.1", "a.jsonl.2"]);
        assert_eq!(span(&f.generation(2)).unwrap().first, 4);
        assert_eq!(span(&f.generation(1)).unwrap().first, 6);
        assert_eq!(span(&f.path).unwrap().first, 1_004);
    }

    #[test]
    fn an_unreadable_generation_fails_the_write() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Files::new(d.path().join("a.jsonl"), POLICY);
        for at in 0..8 {
            f.append(at, D, &line(at)).unwrap();
        }
        fs::write(f.generation(3), "not json\n").unwrap();
        assert!(matches!(
            f.append(5_000, D, &line(5_000)),
            Err(AuditError::Io(_))
        ));
    }

    #[test]
    fn detail_stops_short_of_the_reserved_files() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy {
            reserved_generations: 2,
            ..POLICY
        };
        let mut f = Files::new(d.path().join("a.jsonl"), policy);
        // Detail may fill the current file and one generation: four lines.
        for at in 0..4 {
            f.append(at, D, &line(at)).unwrap();
        }
        assert!(matches!(
            f.append(4, D, &line(4)),
            Err(AuditError::Full { until: 1_002 })
        ));
        assert!(f.refusing(D, 4));
        assert!(!f.refusing(Share::Reserved, 4));
        // The reserved writes still have two more files.
        for at in 4..8 {
            f.append(at, Share::Reserved, &line(at)).unwrap();
        }
        assert!(matches!(
            f.append(8, Share::Reserved, &line(8)),
            Err(AuditError::Full { .. })
        ));
        assert_eq!(
            names(d.path()),
            ["a.jsonl", "a.jsonl.1", "a.jsonl.2", "a.jsonl.3"]
        );
    }

    const RESERVING: Policy = Policy {
        reserved_generations: 2,
        ..POLICY
    };

    /// Fills the detail share (four lines), then writes one reserved line, which rotates into
    /// the first reserved file.
    fn detail_full_then_one_reserved(f: &mut Files) {
        for at in 0..4 {
            f.append(at, D, &line(at)).unwrap();
        }
        assert!(f.append(4, D, &line(4)).is_err());
        f.append(4, Share::Reserved, &line(4)).unwrap();
    }

    #[test]
    fn a_restarted_writer_keeps_detail_out_of_the_reserved_files() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("a.jsonl");
        detail_full_then_one_reserved(&mut Files::new(path.clone(), RESERVING));
        // A new writer has no memory of the refusal, and the current file has room.
        let mut f = Files::new(path, RESERVING);
        assert!(matches!(
            f.append(5, D, &line(5)),
            Err(AuditError::Full { until: 1_002 })
        ));
        assert!(f.refusing(D, 5));
        assert_eq!(
            span(&f.path).unwrap().lines,
            1,
            "the reserved file holds only its line"
        );
        f.append(5, Share::Reserved, &line(5)).unwrap();
    }

    #[test]
    fn detail_rechecks_the_files_when_its_pause_ends() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Files::new(d.path().join("a.jsonl"), RESERVING);
        detail_full_then_one_reserved(&mut f);
        // Fill the reserved file and start another, with records newer than the first two
        // files. The current file has room.
        for at in 5..7 {
            f.append(at, Share::Reserved, &line(at)).unwrap();
        }
        // At 1_002 the oldest file (records 0 and 1) has aged out; the rest are still kept,
        // so the current file is still a reserved one.
        assert!(matches!(
            f.append(1_002, D, &line(1_002)),
            Err(AuditError::Full { until: 1_004 })
        ));
        // At 1_004 the next one ages out too, and the current file is open to detail again.
        f.append(1_004, D, &line(1_004)).unwrap();
    }
}

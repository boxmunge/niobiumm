//! The signer audit's files (spec §2.4): the current file and numbered older generations
//! (`.1` newest). Retention is by time, not by volume: a generation is discarded only once its
//! newest record is older than the retention window, and when the size budget is reached
//! inside that window the audit refuses the write instead of discarding records.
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

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub max_bytes: u64,
    pub max_generations: u32,
    pub retain_secs: i64,
}

impl Policy {
    pub const DEFAULT: Self = Self {
        max_bytes: MAX_BYTES,
        max_generations: MAX_GENERATIONS,
        retain_secs: RETAIN_SECS,
    };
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
    /// While set, the budget is full until this time: writes are refused without touching disk.
    full_until: Option<i64>,
}

impl Files {
    pub fn new(path: PathBuf, policy: Policy) -> Self {
        Self {
            path,
            policy,
            full_until: None,
        }
    }

    pub(crate) fn generation(&self, n: u32) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    }

    /// Whether writes are refused at `now` because the budget is full.
    pub fn refusing(&self, now: i64) -> bool {
        self.full_until.is_some_and(|u| now < u)
    }

    /// `Full` while the budget is used up at `now`, without touching disk.
    pub fn check_room(&self, now: i64) -> Result<(), AuditError> {
        match self.full_until {
            Some(until) if now < until => Err(AuditError::Full { until }),
            _ => Ok(()),
        }
    }

    /// Appends `bytes` (one or more whole lines), rotating first if the file would pass its cap.
    pub fn append(&mut self, now: i64, bytes: &[u8]) -> Result<(), AuditError> {
        self.check_room(now)?;
        let size = match fs::metadata(&self.path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        let projected = size.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if size > 0 && projected > self.policy.max_bytes {
            self.rotate(now)?;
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
    fn generations(&self) -> u32 {
        (1..=self.policy.max_generations.saturating_add(1))
            .take_while(|n| self.generation(*n).exists())
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    fn rotate(&mut self, now: i64) -> Result<(), AuditError> {
        let floor = now.saturating_sub(self.policy.retain_secs);
        let mut k = self.generations();
        // Oldest first: a generation goes only once its newest record has left the window.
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
        }
        if k >= self.policy.max_generations {
            let s = span(&self.generation(k))?;
            let until = s
                .last
                .saturating_add(self.policy.retain_secs)
                .saturating_add(1);
            self.full_until = Some(until);
            eprintln!(
                "signer: audit: refusing to sign: {} files are full and the oldest has records \
                 until {}, inside the {}-second retention; signing resumes at {until}",
                k.saturating_add(1),
                s.last,
                self.policy.retain_secs
            );
            return Err(AuditError::Full { until });
        }
        self.full_until = None;
        for n in (1..=k).rev() {
            fs::rename(self.generation(n), self.generation(n.saturating_add(1)))?;
        }
        fs::rename(&self.path, self.generation(1))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_bytes: 70,
        max_generations: 3,
        retain_secs: 1_000,
    };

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
            f.append(at, &line(at)).unwrap();
        }
        assert_eq!(
            names(d.path()),
            ["a.jsonl", "a.jsonl.1", "a.jsonl.2", "a.jsonl.3"]
        );
        let refused = f.append(8, &line(8));
        assert!(
            matches!(refused, Err(AuditError::Full { until: 1_002 })),
            "{refused:?}"
        );
        assert!(f.refusing(1_001));
        assert_eq!(span(&f.generation(3)).unwrap().first, 0);
        // Nothing on disk changed, and the refusal holds without reading the files again.
        fs::write(f.generation(3), "not json\n").unwrap();
        assert!(matches!(
            f.append(1_001, &line(1_001)),
            Err(AuditError::Full { .. })
        ));
    }

    #[test]
    fn generations_past_the_retention_window_make_room() {
        let d = tempfile::tempdir().unwrap();
        let mut f = Files::new(d.path().join("a.jsonl"), POLICY);
        for at in 0..8 {
            f.append(at, &line(at)).unwrap();
        }
        // At 1_004 the two oldest generations (newest records 1 and 3) are past the window.
        f.append(1_004, &line(1_004)).unwrap();
        assert!(!f.refusing(1_004));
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
            f.append(at, &line(at)).unwrap();
        }
        fs::write(f.generation(3), "not json\n").unwrap();
        assert!(matches!(
            f.append(5_000, &line(5_000)),
            Err(AuditError::Io(_))
        ));
    }
}

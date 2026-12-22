//! Append-only signature audit (spec §2.4): one canonical-JSON line per
//! signature, rotated at a size cap keeping two files.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use nbm_types::canonical_json;
use serde_json::Value;

pub const MAX_BYTES: u64 = 10 * 1024 * 1024;

pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
}

impl AuditLog {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        Self { path, max_bytes }
    }

    fn rotated(&self) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(".1");
        PathBuf::from(p)
    }

    /// Appends `line` (and a newline), rotating first if the file is at the cap.
    pub fn record(&self, line: &Value) -> io::Result<()> {
        let mut bytes = canonical_json(line);
        bytes.push(b'\n');
        let size = match fs::metadata(&self.path) {
            Ok(m) => m.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        let projected = size.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if size > 0 && projected > self.max_bytes {
            fs::rename(&self.path, self.rotated())?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        f.write_all(&bytes)?;
        f.sync_data()
    }

    #[cfg(test)]
    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rotates_keeping_two_files() {
        let d = tempfile::tempdir().unwrap();
        let log = AuditLog::new(d.path().join("signer-audit.jsonl"), 100);
        for i in 0..20 {
            log.record(&json!({"n": i, "pad": "xxxxxxxxxxxxxxxxxxxx"}))
                .unwrap();
        }
        let names: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(fs::metadata(log.path()).unwrap().len() <= 100);
        assert!(fs::read_to_string(log.rotated()).unwrap().ends_with("}\n"));
    }
}

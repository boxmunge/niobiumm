//! Raw export copy: the complete-line prefix of a journal file, byte for byte, taken under
//! the file's exclusive `flock`. The copy is not verified (spec: the exporter reports what
//! the file holds; verification is the reader's job), so a newer `jv` or a broken chain
//! exports as it stands.
use crate::error::JournalError;
use crate::line::{parse_hex32, ZERO_HASH};
use nbm_store::Head;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

const EXPORT_MODE: u32 = 0o640;
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    pub head: Head,
    /// SHA-256 of the exported bytes.
    pub sha256: [u8; 32],
    pub bytes: u64,
}

/// Takes an exclusive flock on `src` (`Locked` if held), then copies its complete-line prefix
/// into `dest` (created new, mode 0640, fsynced). `head` is read from the last complete line
/// as plain JSON (`seq`, `hash`), without chain verification; an empty prefix gives seq 0 and
/// the zero hash. `sha256` and `bytes` describe `dest`.
///
/// # Errors
/// `Io`, `Locked`, or `Corrupt` when the last complete line has no u64 `seq` or 64-hex `hash`.
pub fn export_journal(src: &Path, dest: &Path) -> Result<Exported, JournalError> {
    let file = File::open(src).map_err(|e| JournalError::io(src, e))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return Err(JournalError::Locked {
                path: src.to_path_buf(),
            })
        }
        Err(std::fs::TryLockError::Error(e)) => return Err(JournalError::io(src, e)),
    }
    copy_prefix(&file, src, dest)
}

/// Copies the complete lines of `file` (already flocked by the caller) to a new `dest`.
/// Memory is bounded by the longest line. A failed copy removes `dest`.
pub(crate) fn copy_prefix(file: &File, src: &Path, dest: &Path) -> Result<Exported, JournalError> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(EXPORT_MODE)
        .open(dest)
        .map_err(|e| JournalError::io(dest, e))?;
    let result = stream(file, src, &mut out, dest);
    if result.is_err() {
        drop(out);
        let _ = std::fs::remove_file(dest);
    }
    result
}

fn stream(file: &File, src: &Path, out: &mut File, dest: &Path) -> Result<Exported, JournalError> {
    let mut out = BufWriter::new(out);
    let mut hasher = Sha256::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut last: Option<Vec<u8>> = None;
    let (mut offset, mut bytes, mut lines) = (0u64, 0u64, 0u64);
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match file.read_at(&mut buf, offset) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(JournalError::io(src, e)),
        };
        if n == 0 {
            break;
        }
        offset = offset.saturating_add(len64(n));
        let chunk = buf.get(..n).ok_or_else(|| {
            JournalError::io(
                src,
                std::io::Error::other("read returned more than requested"),
            )
        })?;
        for seg in chunk.split_inclusive(|b| *b == b'\n') {
            pending.extend_from_slice(seg);
            if seg.last() != Some(&b'\n') {
                break;
            }
            out.write_all(&pending)
                .map_err(|e| JournalError::io(dest, e))?;
            hasher.update(&pending);
            bytes = bytes.saturating_add(len64(pending.len()));
            lines = lines.saturating_add(1);
            last = Some(std::mem::take(&mut pending));
        }
    }
    out.flush().map_err(|e| JournalError::io(dest, e))?;
    out.get_ref()
        .sync_all()
        .map_err(|e| JournalError::io(dest, e))?;
    let head = match last {
        None => Head {
            seq: 0,
            hash: ZERO_HASH,
        },
        Some(line) => head_of(&line, src, lines)?,
    };
    Ok(Exported {
        head,
        sha256: hasher.finalize().into(),
        bytes,
    })
}

fn head_of(line: &[u8], src: &Path, n: u64) -> Result<Head, JournalError> {
    let v: serde_json::Value = serde_json::from_slice(line)
        .map_err(|e| JournalError::corrupt(src, n, format!("last line is not JSON: {e}")))?;
    let seq = v
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| JournalError::corrupt(src, n, "last line has no u64 seq"))?;
    let hash = v
        .get("hash")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_hex32)
        .ok_or_else(|| JournalError::corrupt(src, n, "last line has no 64-hex hash"))?;
    Ok(Head { seq, hash })
}

/// `usize` to `u64`; lossless on every supported target.
fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

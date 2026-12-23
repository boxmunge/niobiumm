//! `expected_instance_head`: the instance journal on this box must hold the entry the
//! control plane last saw, so one put back from an older off-box copy can't forget a
//! tombstone or a realm created since.
use super::{refuse, HeadArg};
use crate::paths::Paths;
use nbm_journal::file::MAX_LINE_BYTES;
use nbm_journal::JournalLine;
use nbm_store::witness::hex32;
use nbm_types::{ErrorCode, NbmError};
use std::io::{BufRead, BufReader, Read};

fn unreadable(e: &std::io::Error) -> NbmError {
    eprintln!("admin: restore.finalise: instance.jsonl: {e}");
    refuse(
        ErrorCode::Internal,
        "/args/expected_instance_head",
        "The instance journal can't be read.".into(),
        "Check the journal directory permissions, then run finalise again.",
    )
}

/// Whether `instance.jsonl` holds an entry with this `seq` and `hash`. Read line by line,
/// each at most the journal's line limit; it stops at that `seq`.
fn holds(paths: &Paths, want: &HeadArg) -> Result<bool, NbmError> {
    let f = std::fs::File::open(paths.instance_journal()).map_err(|e| unreadable(&e))?;
    let mut r = BufReader::new(f);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut r)
            .take(MAX_LINE_BYTES)
            .read_until(b'\n', &mut buf)
            .map_err(|e| unreadable(&e))?;
        if n == 0 {
            return Ok(false);
        }
        let Ok(line) = serde_json::from_slice::<JournalLine>(&buf) else {
            return Ok(false);
        };
        if line.seq >= want.seq {
            return Ok(line.seq == want.seq && line.hash.as_str() == want.hash);
        }
    }
}

/// Refuses a finalise whose instance journal lacks the entry the control plane last saw.
/// `seq` 0 with a hash of zeros stands for an empty journal, which every journal extends.
pub(super) fn check(paths: &Paths, want: &HeadArg) -> Result<(), NbmError> {
    if want.seq == 0 && want.hash == hex32(&[0; 32]) {
        return Ok(());
    }
    if holds(paths, want)? {
        return Ok(());
    }
    Err(refuse(
        ErrorCode::Conflict,
        "/args/expected_instance_head",
        format!("The instance journal doesn't hold entry {} that the control plane last saw, so a realm tombstoned or created since may be missing from it.", want.seq),
        "Put back the newest off-box copy of instance.jsonl, which holds that entry, restart the identity service, then run finalise again.",
    ))
}

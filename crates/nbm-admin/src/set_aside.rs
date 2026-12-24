//! The realms set aside at start-up, kept in `run/niobiumm/admin/set-aside` for as long as
//! that file stays (the run directory is a tmpfs, so a reboot clears it).
//!
//! Each line is `aside <step> <realm_id>`. It is written to a new file and renamed into
//! place; with no realm set aside there is no file. `realm.retry_start_up`,
//! `restore.finalise` and `realm.tombstone` take realms out of it. The registry reads it too
//! (`crate::registry`), so front treats a realm set aside as not ready.
use crate::paths::Paths;
use crate::server::io_fail;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Realms set aside, with the start-up step that ended admin while it worked on each.
pub(crate) type Aside = BTreeMap<RealmId, String>;

fn file(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("set-aside")
}

fn parse(text: &str) -> Aside {
    let mut out = Aside::new();
    for line in text.lines() {
        let mut parts = line.split(' ');
        let parsed = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("aside"), Some(step), Some(id), None) => {
                RealmId::parse(id).ok().map(|id| (id, step.to_owned()))
            }
            _ => None,
        };
        match parsed {
            Some((id, step)) => {
                out.insert(id, step);
            }
            None => {
                eprintln!("admin: the set-aside file holds a line it can't read, ignored: {line:?}")
            }
        }
    }
    out
}

/// The realms set aside by an earlier start.
///
/// # Errors
/// `internal` when the file exists but can't be read.
pub(crate) fn load(paths: &Paths) -> Result<Aside, NbmError> {
    let path = file(paths);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(parse(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Aside::new()),
        Err(e) => Err(io_fail("cannot read", &path, &e)),
    }
}

/// Records `aside` for later starts (no file when it is empty).
///
/// # Errors
/// `internal` when the file can't be written, renamed or removed.
pub(crate) fn save(paths: &Paths, aside: &Aside) -> Result<(), NbmError> {
    let path = file(paths);
    if aside.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(io_fail("cannot remove", &path, &e))
            }
            _ => Ok(()),
        };
    }
    let text: String = aside
        .iter()
        .map(|(id, step)| format!("aside {step} {id}\n"))
        .collect();
    let tmp = paths.admin_dir().join("set-aside.new");
    std::fs::write(&tmp, text).map_err(|e| io_fail("cannot write", &tmp, &e))?;
    std::fs::rename(&tmp, &path).map_err(|e| io_fail("cannot rename", &path, &e))
}

const LASTS: &str = "It stays set aside for as long as the run directory keeps /run/niobiumm/admin/set-aside (a tmpfs clears it at reboot).";

/// The realm warning of a realm set aside at start-up.
#[must_use]
pub(crate) fn warning(step: &str) -> serde_json::Value {
    serde_json::json!({
        "code": "realm_start_up_failed",
        "message": format!("Two starts of admin in a row ended during this realm's {step}, so the realm is set aside: front shows it as under maintenance, admin does no work on it and retries nothing by itself, and its ops other than realm.retry_start_up, restore.finalise and realm.tombstone are refused. What the realm already holds is kept. {LASTS} Run realm.retry_start_up to run its start-up work again."),
    })
}

/// The refusal of an op on a realm set aside at start-up.
#[must_use]
pub(crate) fn refusal(slug: &str, step: &str) -> NbmError {
    NbmError::new(
        ErrorCode::RealmNotReady,
        Some("/args/realm".into()),
        format!("Realm {slug} is set aside: two starts of admin in a row ended during its {step}, so its state is start_up_failed and nothing is retried by itself."),
        "Run realm.retry_start_up to run its start-up work again; restore.finalise and realm.tombstone are also taken.",
    )
}

/// The refusal of `restore.finalise` on a realm set aside with an unfinished operation that
/// finalise can't take over in the realm's current state. The record is kept.
#[must_use]
pub(crate) fn intent_refusal(slug: &str, step: &str, op: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        Some("/args/realm".into()),
        format!("Realm {slug} is set aside (two starts of admin in a row ended during its {step}) with an unfinished {op}, which is not retried while the realm is set aside."),
        format!("Run realm.retry_start_up: its recovery finishes the {op}. Or tombstone the realm."),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_file_lists_one_realm_per_line() {
        let a = RealmId::parse("rlm_01jf0000000000000000000001").unwrap();
        let text = format!("aside flush {a}\ngarbage\n");
        assert_eq!(parse(&text), Aside::from([(a, "flush".to_owned())]));
        assert_eq!(parse(""), Aside::new());
    }
}

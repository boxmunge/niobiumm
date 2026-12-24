//! The realms set aside at start-up, kept in `run/niobiumm/admin/set-aside` for as long as
//! that file stays (the run directory is on the host's tmpfs: it survives the container being
//! recreated, and a host reboot clears it).
//!
//! Each line is `aside <step> <realm_id>`, or `retry <step> <realm_id>` once
//! `realm.retry_start_up` has released the realm for admin's next start (which runs its
//! start-up work and drops the line). It is written to a new file and renamed into place;
//! with no realm set aside there is no file. `restore.finalise` and `realm.tombstone` take
//! realms out of it, and a start drops a realm they ended when admin ended before it could
//! (`crate::startup::begin`). Files admin refuses (`crate::run_files`) hold no realm aside.
//! The registry is built from the realms admin holds aside
//! (`crate::startup::Starting::aside`), which include those the file could not record, so
//! front treats a realm set aside as not ready.
use crate::paths::Paths;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A realm set aside: the start-up step that ended admin while it worked on it, and whether
/// `realm.retry_start_up` released it for the next start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub step: String,
    pub retry: bool,
}

/// Realms set aside.
pub(crate) type Aside = BTreeMap<RealmId, Held>;

fn file(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("set-aside")
}

fn parse(text: &str) -> Aside {
    let mut out = Aside::new();
    for line in text.lines() {
        let mut parts = line.split(' ');
        let parsed = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(kind @ ("aside" | "retry")), Some(step), Some(id), None) => {
                RealmId::parse(id).ok().map(|id| {
                    let held = Held {
                        step: step.to_owned(),
                        retry: kind == "retry",
                    };
                    (id, held)
                })
            }
            _ => None,
        };
        match parsed {
            Some((id, held)) => {
                out.insert(id, held);
            }
            None => {
                eprintln!("admin: the set-aside file holds a line it can't read, ignored: {line:?}")
            }
        }
    }
    out
}

/// The realms set aside by an earlier start. A file admin can't read or refuses
/// (`crate::run_files`) is logged and holds no realm aside.
pub(crate) fn load(paths: &Paths) -> Aside {
    match crate::run_files::read(&file(paths)) {
        Ok(Some(text)) => parse(&text),
        Ok(None) => Aside::new(),
        Err(e) => {
            eprintln!(
                "admin: the set-aside file can't be used, so it holds no realm aside: {}",
                e.message
            );
            Aside::new()
        }
    }
}

/// When the set-aside file was last written; `None` when there is none.
pub(crate) fn written_at(paths: &Paths) -> Option<std::time::SystemTime> {
    file(paths)
        .symlink_metadata()
        .and_then(|m| m.modified())
        .ok()
}

/// Records `aside` for later starts (no file when it is empty).
///
/// # Errors
/// `internal` when the file can't be written, renamed or removed.
pub(crate) fn save(paths: &Paths, aside: &Aside) -> Result<(), NbmError> {
    let path = file(paths);
    if aside.is_empty() {
        return crate::run_files::remove(&path);
    }
    let text: String = aside
        .iter()
        .map(|(id, h)| {
            let kind = if h.retry { "retry" } else { "aside" };
            format!("{kind} {} {id}\n", h.step)
        })
        .collect();
    crate::run_files::replace(&path, &text)
}

const LASTS: &str = "It stays set aside across restarts of admin until then, or until the host restarts (which clears /run/niobiumm/admin/set-aside).";

/// What an end is, and what to do when the box ran out of memory.
const ENDS: &str = "An end includes admin being killed, by the box running out of memory too: if so, free memory first.";

/// The advice for an admin that was killed, in the warning and the start-up log.
pub(crate) const KILLED: &str = "If admin was killed (exit 137, usually its memory limit), raise its memory limit before the retry.";

const RELEASED: &str = "realm.retry_start_up has released it: its start-up work runs again at admin's next start. Restart admin to run it.";

const RETRY: &str =
    "Run realm.retry_start_up, then restart admin: the next start runs its start-up work again.";

/// Why a realm held at `step` is set aside, as a clause ("two starts of admin ended ...").
fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

fn why(step: &str) -> String {
    format!("two starts of admin ended during this realm's start-up work before admin's whole start-up work finished, the last during its {step}")
}

/// The warning code of a realm set aside at start-up, in a realm's list or the instance's.
const WARNING: &str = "realm_start_up_failed";

/// The realm warning of a realm set aside at start-up; `retry` when `realm.retry_start_up`
/// released it for the next start; `stale` why the registry could not be rewritten to show
/// it under maintenance, while that lasts.
#[must_use]
pub(crate) fn warning(step: &str, retry: bool, stale: Option<&str>) -> serde_json::Value {
    let way = if retry { RELEASED } else { RETRY };
    let stale = stale.map_or_else(String::new, |why| {
        format!(" Front still serves this realm: the registry could not be rewritten to show it under maintenance, which admin retries at every tick, and at every retry of its start-up work while that is retried. The last failure: {}", nbm_types::logtext::one_line(why, 400))
    });
    serde_json::json!({
        "code": WARNING,
        "message": format!("{}, so the realm is set aside: front shows it as under maintenance, admin does no work on it and retries nothing by itself, and its ops other than realm.retry_start_up, restore.finalise and realm.tombstone are refused. What the realm already holds is kept.{stale} {ENDS} {KILLED} {way} {LASTS}", capital(&why(step))),
    })
}

/// The instance warning of a realm set aside at start-up that is no longer live (its
/// tombstone, or the undoing of its creation, was being finished): it is in no realm's list,
/// yet the clean-up of its files and keys waits for `realm.retry_start_up`. It carries the
/// realm's id in `realm_id`, the one instance warning that does.
#[must_use]
pub(crate) fn not_live_warning(id: &RealmId, held: &Held) -> serde_json::Value {
    let way = if held.retry { RELEASED } else { RETRY };
    serde_json::json!({
        "code": WARNING,
        "realm_id": id,
        "message": format!("Realm {id} is no longer live, but {}, so the clean-up of its files and keys is set aside. {ENDS} {KILLED} {way} {LASTS}", why(&held.step)),
    })
}

/// The refusal of an op on a realm set aside at start-up; `retry` as for [`warning`].
#[must_use]
pub(crate) fn refusal(slug: &str, step: &str, retry: bool) -> NbmError {
    NbmError::new(
        ErrorCode::RealmNotReady,
        Some("/args/realm".into()),
        format!("Realm {slug} is set aside: {}, so its state is start_up_failed and nothing is retried by itself. {ENDS}", why(step)),
        if retry {
            RELEASED.to_owned()
        } else {
            format!("{KILLED} {RETRY} restore.finalise and realm.tombstone are also taken.")
        },
    )
}

/// The refusal of `restore.finalise` on a realm set aside with an unfinished operation that
/// finalise can't take over in the realm's current state. The record is kept.
#[must_use]
pub(crate) fn intent_refusal(slug: &str, step: &str, op: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        Some("/args/realm".into()),
        format!("Realm {slug} is set aside ({}) with an unfinished {op}, which is not retried while the realm is set aside.", why(step)),
        match op {
            "restore.finalise" => "Run realm.retry_start_up and restart admin, then run restore.finalise again with the same arguments: it resumes where it stopped. Or tombstone the realm.".to_owned(),
            _ => format!("Run realm.retry_start_up and restart admin: the next start's recovery finishes the {op}. Or tombstone the realm."),
        },
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_file_lists_one_realm_per_line() {
        let a = RealmId::parse("rlm_01jf0000000000000000000001").unwrap();
        let b = RealmId::parse("rlm_01jf0000000000000000000002").unwrap();
        let text = format!("aside flush {a}\ngarbage\nretry migration {b}\n");
        let held = |step: &str, retry| Held {
            step: step.into(),
            retry,
        };
        assert_eq!(
            parse(&text),
            Aside::from([(a, held("flush", false)), (b, held("migration", true))])
        );
        assert_eq!(parse(""), Aside::new());
    }
}

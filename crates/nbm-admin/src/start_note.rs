//! The note `run/niobiumm/admin/starting`, which admin keeps while its start-up work on the
//! stores runs.
//!
//! While one realm's own start-up step runs (and nothing else does), the note holds the line
//! `doing <step> <realm_id> <ends>`: `<ends>` is how many starts ended during that realm's
//! steps since its start-up work last finished (0 or 1, from `crate::start_ends`). At every
//! other moment of the start-up work it is empty, so a start that ends there is counted as
//! an end outside any realm's step.
//!
//! A stop rewrites it first of all, before the work winds down, as `stopping` followed by
//! the step it interrupts, if any (`stopping <step> <realm_id> <ends>`); it removes the note
//! once the work has ended. A start that ends while the note says `stopping` (a stop that did
//! not finish before the kill) is not counted.
use crate::paths::Paths;
use nbm_types::{NbmError, RealmId};
use std::path::PathBuf;

/// The realm step the note named when it was last written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Doing {
    pub step: String,
    pub id: RealmId,
    /// Starts that ended during this realm's steps since its start-up work last finished.
    pub ends: u32,
}

pub(crate) fn path(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("starting")
}

/// What the note says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Note {
    /// A realm's step was running.
    Doing(Doing),
    /// A stop was under way, during the step `doing` if any.
    Stopping { doing: Option<Doing> },
}

fn doing(step: &str, id: &str, ends: &str) -> Option<Doing> {
    match (RealmId::parse(id), ends.parse::<u32>()) {
        (Ok(id), Ok(ends)) => Some(Doing {
            step: step.to_owned(),
            id,
            ends,
        }),
        _ => None,
    }
}

/// What the note says; `None` for an empty note or one it can't read (logged): a start that
/// ended there is taken as an end outside any realm's step, which charges no realm.
pub(crate) fn parse(text: &str) -> Option<Note> {
    let line = text.lines().next()?;
    let parts: Vec<&str> = line.split(' ').collect();
    let parsed = match parts.as_slice() {
        ["doing", step, id, ends] => doing(step, id, ends).map(Note::Doing),
        ["stopping"] => Some(Note::Stopping { doing: None }),
        ["stopping", step, id, ends] => {
            doing(step, id, ends).map(|d| Note::Stopping { doing: Some(d) })
        }
        _ => None,
    };
    if parsed.is_none() || text.lines().nth(1).is_some() {
        eprintln!(
            "admin: the start-up note holds lines it can't read; no realm is named: {text:?}"
        );
        return None;
    }
    parsed
}

/// Rewrites the note to name `doing`. Written to a new file and renamed over the note, so a
/// start that ends mid-write leaves a whole one.
pub(crate) fn mark(paths: &Paths, doing: &Doing) -> Result<(), NbmError> {
    let text = format!("doing {} {} {}\n", doing.step, doing.id, doing.ends);
    crate::run_files::replace(&path(paths), &text)
}

/// Rewrites the note to say a stop is under way, during `doing` if a realm's step runs.
pub(crate) fn stopping(paths: &Paths, doing: Option<&Doing>) -> Result<(), NbmError> {
    let text = match doing {
        Some(d) => format!("stopping {} {} {}\n", d.step, d.id, d.ends),
        None => "stopping\n".to_owned(),
    };
    crate::run_files::replace(&path(paths), &text)
}

/// Empties the note (creating it if need be). Truncating in place needs no free space.
pub(crate) fn blank(paths: &Paths) -> Result<(), NbmError> {
    crate::run_files::truncate(&path(paths))
}

/// Removes the note; one already gone is fine.
pub(crate) fn clear(paths: &Paths) {
    if let Err(e) = crate::run_files::remove(&path(paths)) {
        eprintln!("admin: the start-up note is not removed: {}", e.message);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_note_names_the_step_running_and_the_ends_before() {
        let b = RealmId::parse("rlm_01jf0000000000000000000002").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path().to_path_buf());
        std::fs::create_dir_all(paths.admin_dir()).unwrap();
        let doing = Doing {
            step: "recovery".into(),
            id: b,
            ends: 1,
        };
        mark(&paths, &doing).unwrap();
        let text = std::fs::read_to_string(path(&paths)).unwrap();
        blank(&paths).unwrap();
        let blanked = std::fs::read(path(&paths)).unwrap();
        assert_eq!(parse(&text), Some(Note::Doing(doing.clone())));
        assert!(blanked.is_empty());
        stopping(&paths, Some(&doing)).unwrap();
        let stopped = std::fs::read_to_string(path(&paths)).unwrap();
        stopping(&paths, None).unwrap();
        let idle = std::fs::read_to_string(path(&paths)).unwrap();
        assert_eq!(stopped, format!("stopping recovery {b} 1\n"));
        let doing_some = Some(doing.clone());
        assert_eq!(parse(&stopped), Some(Note::Stopping { doing: doing_some }));
        assert_eq!(idle, "stopping\n");
        assert_eq!(parse(&idle), Some(Note::Stopping { doing: None }));
        assert_eq!(parse(&format!("stopping carry flush {b}\n")), None);
        assert_eq!(parse(""), None);
        assert_eq!(parse("garbage\n"), None);
        assert_eq!(parse(&format!("doing flush {b}\n")), None);
    }
}

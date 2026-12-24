//! The note `run/niobiumm/admin/starting`, which admin keeps while its start-up work on the
//! stores runs.
//!
//! While one realm's own start-up step runs (and nothing else does), the note holds the line
//! `doing <step> <realm_id> <ends>`: `<ends>` is how many starts in a row before this one
//! ended during that same step of that same realm (0 or 1). At every other moment of the
//! start-up work it is empty, so a start that ends there names no realm.
//!
//! A stop rewrites it first of all, before the work winds down, as `stopping` followed by
//! the step it interrupts, if any (`stopping <step> <realm_id> <ends>`), and removes it once
//! the work has ended. A start that ends while the note says `stopping` (a stop that did not
//! finish before the kill) charges no realm.
use crate::paths::Paths;
use crate::server::io_fail;
use nbm_types::{NbmError, RealmId};
use std::path::PathBuf;

/// The realm step the note named when it was last written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Doing {
    pub step: String,
    pub id: RealmId,
    /// Starts in a row before that one that ended during this same step.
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
    /// A stop was under way, during the step named if any.
    Stopping(Option<Doing>),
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
/// ended there is charged to no realm.
pub(crate) fn parse(text: &str) -> Option<Note> {
    let line = text.lines().next()?;
    let mut parts = line.split(' ');
    let parsed = match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some("doing"), Some(step), Some(id), Some(ends), None) => {
            doing(step, id, ends).map(Note::Doing)
        }
        (Some("stopping"), None, None, None, None) => Some(Note::Stopping(None)),
        (Some("stopping"), Some(step), Some(id), Some(ends), None) => {
            doing(step, id, ends).map(|d| Note::Stopping(Some(d)))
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
    write(
        paths,
        &format!("doing {} {} {}\n", doing.step, doing.id, doing.ends),
    )
}

/// Rewrites the note to say a stop is under way, during `doing` if a realm's step runs.
pub(crate) fn stopping(paths: &Paths, doing: Option<&Doing>) -> Result<(), NbmError> {
    write(
        paths,
        &doing.map_or_else(
            || "stopping\n".to_owned(),
            |d| format!("stopping {} {} {}\n", d.step, d.id, d.ends),
        ),
    )
}

fn write(paths: &Paths, text: &str) -> Result<(), NbmError> {
    let (note, tmp) = (path(paths), paths.admin_dir().join("starting.new"));
    std::fs::write(&tmp, text).map_err(|e| io_fail("cannot write", &tmp, &e))?;
    std::fs::rename(&tmp, &note).map_err(|e| io_fail("cannot rename", &note, &e))
}

/// Empties the note (creating it if need be). Truncating in place needs no free space.
pub(crate) fn blank(paths: &Paths) -> Result<(), NbmError> {
    let note = path(paths);
    std::fs::File::create(&note)
        .map(drop)
        .map_err(|e| io_fail("cannot empty", &note, &e))
}

/// Removes the note; one already gone is fine.
pub(crate) fn clear(paths: &Paths) {
    let note = path(paths);
    match std::fs::remove_file(&note) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("admin: cannot remove {}: {e}", note.display());
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_note_names_the_step_running_and_the_ends_before() {
        let b = RealmId::parse("rlm_01jf0000000000000000000002").unwrap();
        let dir = std::env::temp_dir().join(format!("nbm-note-{}", std::process::id()));
        let paths = Paths::new(dir.clone());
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
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(stopped, format!("stopping recovery {b} 1\n"));
        assert_eq!(parse(&stopped), Some(Note::Stopping(Some(doing))));
        assert_eq!(parse(&idle), Some(Note::Stopping(None)));
        assert_eq!(parse(""), None);
        assert_eq!(parse("garbage\n"), None);
        assert_eq!(parse(&format!("doing flush {b}\n")), None);
    }
}

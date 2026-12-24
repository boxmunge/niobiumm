//! The file `run/niobiumm/admin/ends`: how many starts of admin ended, without a stop, during
//! a realm's start-up work before it finished, counted per realm.
//!
//! Each line is `<realm_id> <n>` (starts that ended during any of that realm's steps since the
//! whole start-up work last finished). A realm's line goes when it is set aside; the file goes
//! when the whole start-up work is done. With nothing counted there is no file. An end outside any realm's step is not
//! counted: no store is open there, so `front` can't cause it and setting realms aside can't
//! cure it; the control plane's own restart bound stops such a loop. A line `outside <n>` an
//! earlier build wrote is ignored.
use crate::paths::Paths;
use crate::start_note::{Doing, Note};
use nbm_types::{NbmError, RealmId};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The count at which a realm is set aside.
pub(crate) const LIMIT: u32 = 2;

/// The counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ends {
    pub realms: BTreeMap<RealmId, u32>,
}

impl Ends {
    pub(crate) fn is_empty(&self) -> bool {
        self.realms.is_empty()
    }
}

pub(crate) fn path(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("ends")
}

fn parse(text: &str) -> Ends {
    let mut out = Ends::default();
    for line in text.lines() {
        let mut parts = line.split(' ');
        let (key, n) = match (parts.next(), parts.next(), parts.next()) {
            (Some(key), Some(n), None) => (key, n.parse::<u32>().ok()),
            _ => ("", None),
        };
        match (key, n.map(|n| (RealmId::parse(key), n))) {
            ("outside", Some(_)) => {}
            (_, Some((Ok(id), n))) => {
                out.realms.insert(id, n);
            }
            _ => eprintln!("admin: the ends file holds a line it can't read, ignored: {line:?}"),
        }
    }
    out
}

/// The counts an earlier start left. A file admin can't read or refuses is logged and counts
/// nothing.
pub(crate) fn load(paths: &Paths) -> Ends {
    match crate::run_files::read(&path(paths)) {
        Ok(Some(text)) => parse(&text),
        Ok(None) => Ends::default(),
        Err(e) => {
            eprintln!(
                "admin: the ends file can't be used, so no earlier end is counted: {}",
                e.message
            );
            Ends::default()
        }
    }
}

/// Records `ends` (no file when nothing is counted).
///
/// # Errors
/// When the file can't be written, renamed or removed.
pub(crate) fn save(paths: &Paths, ends: &Ends) -> Result<(), NbmError> {
    if ends.is_empty() {
        return crate::run_files::remove(&path(paths));
    }
    let text: String = ends
        .realms
        .iter()
        .map(|(id, n)| format!("{id} {n}\n"))
        .collect();
    crate::run_files::replace(&path(paths), &text)
}

/// Counts the end `note` says the last start had, into `ends`, setting realms aside in
/// `aside` when a count reaches [`LIMIT`]. Returns whether anything was counted.
pub(crate) fn count_end(
    note: Option<Note>,
    ends: &mut Ends,
    aside: &mut crate::set_aside::Aside,
) -> bool {
    let held = |step: &str| crate::set_aside::Held {
        step: step.to_owned(),
        retry: false,
    };
    match note {
        Some(Note::Doing(Doing { step, id, ends: n })) => {
            if aside.contains_key(&id) {
                return false;
            }
            let had = ends.realms.get(&id).copied().unwrap_or(0);
            if had == n.saturating_add(1) {
                // A start counted this end and ended before it emptied the note.
                eprintln!("admin: the end the start-up note names during the {step} of {id} is already counted");
                return false;
            }
            let count = had.max(n).saturating_add(1);
            if count >= LIMIT {
                eprintln!("admin: {count} start-ups ended during the start-up work of {id}, the last during its {step} (an end includes admin being killed, by the box running out of memory too); that realm is set aside until realm.retry_start_up, restore.finalise or realm.tombstone. {}", crate::set_aside::KILLED);
                ends.realms.remove(&id);
                aside.insert(id, held(&step));
            } else {
                eprintln!("admin: the last start-up ended during the {step} of {id}; it runs again, and the realm is set aside if a start ends during its start-up work again before that work finishes");
                ends.realms.insert(id, count);
            }
        }
        Some(Note::Stopping { .. }) => {
            eprintln!("admin: the last start-up was stopped and ended before the stop finished; no end is counted");
            return false;
        }
        None => {
            eprintln!("admin: the last start-up ended during admin's own start-up work, outside any realm's step; no realm is charged or set aside (no store is open there). If admin keeps ending there, its own log above says why");
            return false;
        }
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_file_counts_ends_per_realm_and_ignores_an_outside_line() {
        let a = RealmId::parse("rlm_01jf0000000000000000000001").unwrap();
        let b = RealmId::parse("rlm_01jf0000000000000000000002").unwrap();
        let text = format!("{a} 1\ngarbage\n{b} 0\noutside 1\n{a}\n");
        let want = Ends {
            realms: BTreeMap::from([(a, 1), (b, 0)]),
        };
        assert_eq!(parse(&text), want);
        assert_eq!(parse(""), Ends::default());
    }

    #[test]
    fn an_end_already_in_the_file_is_not_counted_again() {
        let a = RealmId::parse("rlm_01jf0000000000000000000001").unwrap();
        let note = |n| {
            Some(Note::Doing(Doing {
                step: "migration".into(),
                id: a,
                ends: n,
            }))
        };
        let mut aside = crate::set_aside::Aside::new();
        // The note's end was counted into the file; the note was not emptied after it.
        let mut ends = Ends {
            realms: BTreeMap::from([(a, 1)]),
        };
        assert!(!count_end(note(0), &mut ends, &mut aside));
        assert_eq!(ends.realms.get(&a), Some(&1));
        assert!(aside.is_empty());
        // A second end, noted with the count of one, sets the realm aside.
        assert!(count_end(note(1), &mut ends, &mut aside));
        assert!(aside.contains_key(&a));
        // A first end, nothing in the file yet, counts one.
        let (mut ends, mut aside) = (Ends::default(), crate::set_aside::Aside::new());
        assert!(count_end(note(0), &mut ends, &mut aside));
        assert_eq!(ends.realms.get(&a), Some(&1));
    }
}

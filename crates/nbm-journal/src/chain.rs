//! The chain rules a line must satisfy to follow the lines before it (spec §4.2, §11).
use crate::line::{parse_hex32, Event, JournalLine, Origin, ZERO_HASH};
use crate::subject::{check, Scope};
use nbm_store::Head;
use nbm_types::RealmId;
use serde_json::Value;

/// What kind of journal a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `journal/<realm_id>.jsonl`: one realm's lines.
    Realm,
    /// `journal/instance.jsonl`: `realm.created` and `realm.tombstoned`, `admin` only.
    Instance,
}

/// The verified state after the lines seen so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainState {
    pub kind: Kind,
    pub head: Head,
    /// The realm of a realm journal, fixed by its first line.
    pub realm_id: Option<RealmId>,
}

impl ChainState {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            head: Head {
                seq: 0,
                hash: ZERO_HASH,
            },
            realm_id: None,
        }
    }

    /// Checks that `line`'s hash is right and that it follows the current head, then
    /// advances to it.
    pub fn accept(&mut self, line: &JournalLine) -> Result<(), String> {
        self.accept_hashed(line, line.compute_hash())
    }

    /// As [`ChainState::accept`], with `hash` the line's computed hash (`parse_line`'s).
    pub fn accept_hashed(&mut self, line: &JournalLine, hash: [u8; 32]) -> Result<(), String> {
        if hash != line.head().hash {
            return Err("hash does not match the line".into());
        }
        if self.head.seq == 0 {
            self.check_first(line)?;
        } else {
            let want = self.head.seq.checked_add(1).ok_or("seq overflows")?;
            if line.seq != want {
                return Err(format!("seq is {}, expected {want}", line.seq));
            }
            if line.prev_bytes() != self.head.hash {
                return Err("prev is not the previous line's hash".into());
            }
        }
        match self.kind {
            Kind::Realm => {
                if *self.realm_id.get_or_insert(line.realm_id) != line.realm_id {
                    return Err("realm_id differs from the journal's realm".into());
                }
                // Exactly what a commit could have written: a known subject shape, and a
                // `front` origin only on an event `front` may stage.
                check(Scope::Realm, line.event, &line.subject)?;
                if line.origin == Origin::Front && !line.event.front_may_stage() {
                    return Err(format!(
                        "{} is admin-only but has origin front",
                        line.event.as_str()
                    ));
                }
            }
            Kind::Instance => {
                if line.origin != Origin::Admin {
                    return Err("instance journal lines are admin-origin".into());
                }
                check(Scope::Instance, line.event, &line.subject)?;
                let subject_realm = line.subject.get("realm_id").and_then(Value::as_str);
                if subject_realm != Some(line.realm_id.to_string().as_str()) {
                    return Err("realm_id differs from the subject's realm_id".into());
                }
            }
        }
        self.head = line.head();
        Ok(())
    }

    /// Spec §4.2: a realm journal starts with `realm.created` (seq 1, zero `prev`), or after a
    /// re-anchor with `journal.started` linked to the superseded file's last line (§11).
    fn check_first(&self, line: &JournalLine) -> Result<(), String> {
        let (seq, prev) = match (self.kind, line.event) {
            (Kind::Realm, Event::JournalStarted) => {
                check(Scope::Realm, Event::JournalStarted, &line.subject)?;
                let last_seq = line
                    .subject
                    .get("superseded_last_seq")
                    .and_then(Value::as_u64);
                let last_hash = line
                    .subject
                    .get("superseded_last_hash")
                    .and_then(Value::as_str)
                    .and_then(parse_hex32);
                match (last_seq, last_hash) {
                    (Some(s), Some(h)) => (s.checked_add(1).ok_or("seq overflows")?, h),
                    _ => (1, ZERO_HASH),
                }
            }
            (Kind::Realm, Event::RealmCreated) | (Kind::Instance, _) => (1, ZERO_HASH),
            (Kind::Realm, _) => {
                return Err("a realm journal starts with realm.created or journal.started".into())
            }
        };
        if line.seq != seq || line.prev_bytes() != prev {
            return Err(format!(
                "the first line must have seq {seq} and the matching prev"
            ));
        }
        Ok(())
    }
}

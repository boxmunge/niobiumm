//! `journal/instance.jsonl`: `realm.created` and `realm.tombstoned`. Together they define
//! the set of realms (spec §2.2, §4.2). Only `admin` writes it, directly; an appended line
//! is the commit point of realm creation and of tombstoning (spec §10).
use crate::chain::Kind;
use crate::error::JournalError;
use crate::export::{copy_prefix, Exported};
use crate::file::{read_lines, JournalFile};
use crate::line::{Actor, Event, JournalLine, Origin};
use nbm_store::Head;
use nbm_types::{Host, RealmId, RealmSlug};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmEntry {
    pub slug: RealmSlug,
    pub auth_host: Host,
    /// `at` of the `realm.created` line.
    pub created_at: i64,
}

/// The realm history the lines describe.
#[derive(Debug, Clone, Default)]
struct History {
    created: BTreeMap<RealmId, RealmEntry>,
    /// Tombstoned realms and their slugs; neither is ever reused.
    tombstoned: BTreeMap<RealmId, RealmSlug>,
}

fn subject_str<'a>(line: &'a JournalLine, key: &str) -> Option<&'a str> {
    line.subject.get(key).and_then(Value::as_str)
}

impl History {
    fn live(&self) -> impl Iterator<Item = (&RealmId, &RealmEntry)> {
        self.created
            .iter()
            .filter(|(id, _)| !self.tombstoned.contains_key(*id))
    }

    fn tombstoned(&self, slug_or_id: &str) -> bool {
        self.tombstoned
            .iter()
            .any(|(id, slug)| slug.as_str() == slug_or_id || id.to_string() == slug_or_id)
    }

    /// Checks one line against the history so far and records it.
    fn apply(&mut self, line: &JournalLine) -> Result<(), String> {
        let id = line.realm_id;
        let seq = line.seq;
        let slug = subject_str(line, "slug")
            .and_then(|s| RealmSlug::parse(s).ok())
            .ok_or(format!("seq {seq}: bad slug"))?;
        match line.event {
            Event::RealmCreated => {
                let auth_host = subject_str(line, "auth_host")
                    .and_then(|s| Host::parse(s).ok())
                    .ok_or(format!("seq {seq}: bad auth_host"))?;
                if self.created.contains_key(&id) {
                    return Err(format!("seq {seq}: realm {id} already exists"));
                }
                if self.tombstoned(slug.as_str()) {
                    return Err(format!("seq {seq}: slug {slug} is tombstoned"));
                }
                if self.live().any(|(_, e)| e.slug == slug) {
                    return Err(format!("seq {seq}: slug {slug} is in use"));
                }
                let entry = RealmEntry {
                    slug,
                    auth_host,
                    created_at: line.at,
                };
                self.created.insert(id, entry);
            }
            Event::RealmTombstoned => {
                let live = self.live().any(|(i, e)| *i == id && e.slug == slug);
                if !live {
                    return Err(format!(
                        "seq {seq}: tombstone for {id}, which is not a live realm with slug {slug}"
                    ));
                }
                self.tombstoned.insert(id, slug);
            }
            other => {
                return Err(format!(
                    "seq {seq}: {} is not an instance event",
                    other.as_str()
                ))
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct InstanceJournal {
    file: JournalFile,
    history: History,
}

impl InstanceJournal {
    /// Creates a new, empty instance journal. Fails if it exists.
    ///
    /// # Errors
    /// `Io` or `Locked`.
    pub fn create(path: &Path) -> Result<Self, JournalError> {
        Ok(Self {
            file: JournalFile::create_kind(path, Kind::Instance)?,
            history: History::default(),
        })
    }

    /// Opens, locks and verifies an existing instance journal, syncs it, and rebuilds the
    /// realm set. The last line may be one an earlier process wrote but could not sync, so
    /// the file is synced before anything acts on it; when that fails the handle is
    /// poisoned ([`InstanceJournal::is_poisoned`]): creations and tombstones it may hold are
    /// not settled, and no append is made, until a later open syncs it.
    ///
    /// # Errors
    /// `Torn` if it ends in a partial line (see [`InstanceJournal::recover_torn_tail`]),
    /// `Corrupt` / `BadRecord` if the chain or the realm history is invalid, `Io`, `Locked`.
    pub fn open(path: &Path) -> Result<Self, JournalError> {
        let mut file = JournalFile::open_kind(path, Kind::Instance)?;
        // A failure is kept as the poison flag; the caller reports it.
        let _ = file.sync_or_poison();
        if let Some(offset) = file.torn_tail() {
            return Err(JournalError::Torn {
                path: path.to_path_buf(),
                offset,
            });
        }
        let mut history = History::default();
        for line in read_lines(path, Kind::Instance)? {
            history
                .apply(&line)
                .map_err(|r| JournalError::bad_record(path, r))?;
        }
        Ok(Self { file, history })
    }

    /// Crash recovery only: truncates a trailing partial line, the remains of an append
    /// that never reached its commit point. Returns where the line started, if there was one.
    ///
    /// # Errors
    /// As [`InstanceJournal::open`], plus any truncation error.
    pub fn recover_torn_tail(path: &Path) -> Result<Option<u64>, JournalError> {
        let mut file = JournalFile::open_kind(path, Kind::Instance)?;
        let torn = file.torn_tail();
        if torn.is_some() {
            file.reconcile_tail(&[])
                .map_err(|e| JournalError::io(path, e))?;
        }
        Ok(torn)
    }

    /// The realms that exist: created and not tombstoned.
    #[must_use]
    pub fn realms(&self) -> BTreeMap<RealmId, RealmEntry> {
        self.history
            .live()
            .map(|(id, e)| (*id, e.clone()))
            .collect()
    }

    /// Every realm ever created, tombstoned ones included.
    #[must_use]
    pub fn known(&self) -> Vec<RealmId> {
        self.history.created.keys().copied().collect()
    }

    /// Whether a tombstone names this slug or `realm_id`.
    #[must_use]
    pub fn is_tombstoned(&self, slug_or_id: &str) -> bool {
        self.history.tombstoned(slug_or_id)
    }

    #[must_use]
    pub fn head(&self) -> Head {
        self.file.head()
    }

    /// Whether an append failed after its bytes reached the file (its sync failed): the
    /// file may hold a line this handle never applied, so only a fresh open (the next start)
    /// knows the realm set, and every later append is refused until then.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.file.is_poisoned()
    }

    /// The same raw copy as [`crate::export_journal`], through the flock this handle holds.
    ///
    /// # Errors
    /// `Io`, or `Corrupt` when the last complete line has no head fields.
    pub fn export_to(&self, dest: &Path) -> Result<Exported, JournalError> {
        copy_prefix(self.file.file(), self.file.path(), dest)
    }

    fn append(
        &mut self,
        at: i64,
        actor: &Actor<'_>,
        realm_id: &RealmId,
        event: Event,
        subject: Value,
    ) -> Result<Head, JournalError> {
        let path = self.file.path().to_path_buf();
        let line = JournalLine::seal(
            self.file.head(),
            at,
            Origin::Admin,
            realm_id,
            event,
            subject,
            actor.to_value(),
            json!({}),
        )
        .ok_or_else(|| JournalError::bad_record(&path, "seq overflows"))?;
        // Check against the history before anything reaches the file.
        let mut next = self.history.clone();
        next.apply(&line)
            .map_err(|r| JournalError::bad_record(&path, r))?;
        self.file
            .append(std::slice::from_ref(&line))
            .map_err(|e| JournalError::io(&path, e))?;
        self.history = next;
        Ok(self.file.head())
    }

    /// Appends `realm.created {realm_id, slug, auth_host}`: the commit point of creation.
    ///
    /// # Errors
    /// `BadRecord` if the realm exists, or the slug is in use or tombstoned; `Io`.
    pub fn append_created(
        &mut self,
        at: i64,
        actor: &Actor<'_>,
        realm_id: &RealmId,
        slug: &RealmSlug,
        auth_host: &Host,
    ) -> Result<Head, JournalError> {
        let subject = json!({"realm_id": realm_id.to_string(), "slug": slug.as_str(), "auth_host": auth_host.as_str()});
        self.append(at, actor, realm_id, Event::RealmCreated, subject)
    }

    /// Appends `realm.tombstoned {realm_id, slug}`: the commit point of tombstoning.
    ///
    /// # Errors
    /// `BadRecord` if the realm isn't live; `Io`.
    pub fn append_tombstoned(
        &mut self,
        at: i64,
        actor: &Actor<'_>,
        realm_id: &RealmId,
    ) -> Result<Head, JournalError> {
        let slug = self
            .realms()
            .get(realm_id)
            .map(|e| e.slug.clone())
            .ok_or_else(|| {
                JournalError::bad_record(
                    self.file.path(),
                    format!("realm {realm_id} is not a live realm"),
                )
            })?;
        let subject = json!({"realm_id": realm_id.to_string(), "slug": slug.as_str()});
        self.append(at, actor, realm_id, Event::RealmTombstoned, subject)
    }
}

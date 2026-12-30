//! The shared state every connection's ops run against.
use crate::locks::RealmLocks;
use crate::paths::Paths;
use nbm_journal::{export_journal, Exported, InstanceJournal, JournalError, RealmEntry};
use nbm_proto::{CallError, SignerClient, SignerRequest};
use nbm_store::Pool;
use nbm_types::{Clock, ErrorCode, NbmError, RealmId, RealmSlug};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

/// How long health waits for the signer socket before calling it unreachable.
const RECONNECT_WINDOW: Duration = Duration::from_secs(2);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// A connection idle this long is remade before the next call is sent: well inside the
/// signer's idle close, so a request never races the signer closing the connection.
const RECONNECT_AFTER: Duration = nbm_proto::IDLE_CLOSE.saturating_sub(Duration::from_secs(10));
// A zero would reconnect before every call; IDLE_CLOSE must stay above the 10 s margin.
const _: () = assert!(
    !RECONNECT_AFTER.is_zero() && RECONNECT_AFTER.as_nanos() < nbm_proto::IDLE_CLOSE.as_nanos()
);

/// The signer connection. A broken call drops it, and the next call reconnects.
pub struct SignerHandle {
    paths: Paths,
    uid: u32,
    client: AsyncMutex<Option<SignerClient>>,
    reconnect_after: Duration,
}

impl SignerHandle {
    /// Connects now, retrying for `window` (startup uses the contract's 30 s).
    ///
    /// # Errors
    /// `internal` naming the socket when it can't be reached or isn't owned by `uid`.
    pub async fn connect(paths: Paths, uid: u32, window: Duration) -> Result<Self, NbmError> {
        let client =
            SignerClient::connect_with_timeouts(&paths.signer_sock(), uid, window, CALL_TIMEOUT)
                .await?;
        Ok(Self {
            paths,
            uid,
            client: AsyncMutex::new(Some(client)),
            reconnect_after: RECONNECT_AFTER,
        })
    }

    /// Remakes a connection idle for `after` before its next call. Test builds only.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_reconnect_after(mut self, after: Duration) -> Self {
        self.reconnect_after = after;
        self
    }

    /// One signer call, serialised with every other. It is sent once more on a new
    /// connection only when sending it twice cannot do harm: the old connection refused it
    /// before taking any byte, or it is a read-only `ping` or `key.list`, or `realm.drop`,
    /// which the signer applies idempotently. Every other op, `key.generate` and
    /// `key.activate` above all, is never repeated after a transport failure: it may have
    /// been applied.
    ///
    /// # Errors
    /// Whatever the client reports; a broken connection is re-made on the next call.
    pub async fn call(&self, req: SignerRequest) -> Result<Value, NbmError> {
        let repeatable = matches!(
            req,
            SignerRequest::Ping {}
                | SignerRequest::KeyList { .. }
                | SignerRequest::RealmDrop { .. }
        );
        let mut slot = self.client.lock().await;
        match self.call_on(&mut slot, req.clone()).await {
            Err(CallError::Undelivered(_)) => self.call_on(&mut slot, req).await,
            Err(CallError::Transport(_)) if repeatable => self.call_on(&mut slot, req).await,
            done => done,
        }
        .map_err(NbmError::from)
    }

    async fn call_on(
        &self,
        slot: &mut Option<SignerClient>,
        req: SignerRequest,
    ) -> Result<Value, CallError> {
        if slot
            .as_ref()
            .is_some_and(|c| c.idle_for() >= self.reconnect_after)
        {
            *slot = None;
        }
        let client = match slot {
            Some(c) => c,
            None => slot.insert(
                SignerClient::connect_with_timeouts(
                    &self.paths.signer_sock(),
                    self.uid,
                    RECONNECT_WINDOW,
                    CALL_TIMEOUT,
                )
                .await
                .map_err(CallError::Transport)?,
            ),
        };
        let out = client.call(req).await;
        if matches!(
            out,
            Err(CallError::Transport(_) | CallError::Undelivered(_))
        ) {
            *slot = None;
        }
        out
    }
}

enum Table {
    Open(Box<InstanceJournal>),
    /// `instance.jsonl` was written by a newer version; the realm set comes from the
    /// registry and every realm is `journal_too_new` (contract §9.1).
    TooNew(BTreeMap<RealmId, RealmEntry>),
}

/// The realm set, from `instance.jsonl` only (spec §2.2).
#[derive(Clone)]
pub struct RealmTable {
    table: Arc<Mutex<Table>>,
}

/// A missing `instance.jsonl` is only created on a root holding no realm state. Beside any
/// realm journal, witness, configuration or store it is lost data: recreating it empty
/// would forget every realm and every tombstone.
fn refuse_unless_pristine(paths: &Paths) -> Result<(), NbmError> {
    let checks = [
        (paths.journal_dir(), Some("jsonl")),
        (paths.witness_dir(), None),
        (paths.config_dir(), Some("json")),
        (paths.stores_dir(), Some("sqlite")),
    ];
    for (dir, ext) in checks {
        if let Some(found) = first_entry(&dir, ext)? {
            return Err(NbmError::internal(
                format!(
                    "{} is missing, but realm state exists ({}).",
                    paths.instance_journal().display(),
                    found.display()
                ),
                "Put back instance.jsonl from the newest off-box copy, then start admin again.",
            ));
        }
    }
    Ok(())
}

/// The first entry of `dir` (with extension `ext`, when given); a missing `dir` holds none.
fn first_entry(
    dir: &std::path::Path,
    ext: Option<&str>,
) -> Result<Option<std::path::PathBuf>, NbmError> {
    let fail = |e: std::io::Error| {
        NbmError::internal(
            format!("cannot read {}: {e}", dir.display()),
            "Check the directory's permissions, then start admin again.",
        )
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fail(e)),
    };
    for entry in entries {
        let p = entry.map_err(fail)?.path();
        if ext.is_none_or(|x| p.extension().is_some_and(|e| e == x)) {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// What a slug resolves to.
pub enum Lookup {
    Found(RealmId, RealmEntry),
    Tombstoned,
    Unknown,
}

/// The refusal of what a too-new instance journal rules out (`what`).
pub(crate) fn too_new(what: &str) -> NbmError {
    NbmError::new(
        ErrorCode::RealmNotReady,
        None,
        format!("The instance journal was written by a newer version; {what}."),
        "Run the newer version of the identity service.",
    )
}

impl RealmTable {
    /// Opens and locks `instance.jsonl`, creating it only on a pristine root. If its format
    /// is newer than this binary, falls back to the registry for the realm names.
    ///
    /// # Errors
    /// A missing instance journal beside realm state, or any other failure to read it:
    /// admin must not guess the realm set.
    pub fn load(paths: &Paths) -> Result<Self, NbmError> {
        let path = paths.instance_journal();
        let opened = if path.exists() {
            // A partial last line never reached its commit point (a whole line): it is cut
            // off, and recovery settles the creation or tombstone it belonged to.
            match InstanceJournal::open(&path) {
                Err(JournalError::Torn { .. }) => {
                    if let Some(at) = InstanceJournal::recover_torn_tail(&path)? {
                        eprintln!("admin: instance.jsonl: partial last line cut at byte {at}");
                    }
                    InstanceJournal::open(&path)
                }
                opened => opened,
            }
        } else {
            refuse_unless_pristine(paths)?;
            InstanceJournal::create(&path)
        };
        let table = match opened {
            Ok(j) => {
                if j.is_poisoned() {
                    eprintln!(
                        "admin: {} could not be synced, so a creation or tombstone its last line may hold is not settled, and no realm is created or tombstoned, until a start syncs it",
                        path.display()
                    );
                }
                Table::Open(Box::new(j))
            }
            Err(JournalError::TooNew { .. }) => {
                let reg = nbm_store::read_registry(&paths.config_dir())?;
                Table::TooNew(
                    reg.slugs
                        .into_iter()
                        .map(|(slug, e)| {
                            let entry = RealmEntry {
                                slug,
                                auth_host: e.auth_host,
                                created_at: 0,
                            };
                            (e.realm_id, entry)
                        })
                        .collect(),
                )
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            table: Arc::new(Mutex::new(table)),
        })
    }

    fn locked(&self) -> std::sync::MutexGuard<'_, Table> {
        // Nothing here leaves the table half-updated, so a poisoned guard is still sound.
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every live realm, and whether the instance journal is too new to trust.
    pub fn all(&self) -> (BTreeMap<RealmId, RealmEntry>, bool) {
        match &*self.locked() {
            Table::Open(j) => (j.realms(), false),
            Table::TooNew(m) => (m.clone(), true),
        }
    }

    /// Every realm the instance journal names, tombstoned ones included (the live ones when
    /// it is too new).
    pub fn known(&self) -> Vec<RealmId> {
        match &*self.locked() {
            Table::Open(j) => j.known(),
            Table::TooNew(m) => m.keys().copied().collect(),
        }
    }

    /// Appends `realm.created` to the instance journal: the commit point of creation.
    ///
    /// # Errors
    /// `realm_not_ready` when the instance journal is too new to write; the journal's own
    /// refusal (slug in use or tombstoned) or I/O error otherwise.
    pub fn append_created(
        &self,
        at: i64,
        actor: &nbm_journal::Actor<'_>,
        id: &RealmId,
        slug: &RealmSlug,
        auth_host: &nbm_types::Host,
    ) -> Result<(), NbmError> {
        match &mut *self.locked() {
            Table::Open(j) => j
                .append_created(at, actor, id, slug, auth_host)
                .map(drop)
                .map_err(Into::into),
            Table::TooNew(_) => Err(too_new("no realm can be created")),
        }
    }

    /// Appends `realm.tombstoned` to the instance journal: the commit point of tombstoning.
    /// Returns the instance journal's new head, the tombstone's own line.
    ///
    /// # Errors
    /// `realm_not_ready` when the instance journal is too new to write; the journal's own
    /// refusal or I/O error otherwise.
    pub fn append_tombstoned(
        &self,
        at: i64,
        actor: &nbm_journal::Actor<'_>,
        id: &RealmId,
    ) -> Result<nbm_store::Head, NbmError> {
        match &mut *self.locked() {
            Table::Open(j) => j.append_tombstoned(at, actor, id).map_err(Into::into),
            Table::TooNew(_) => Err(too_new("no realm can be tombstoned")),
        }
    }

    /// Copies `instance.jsonl` to `dest` under the table's mutex, which is its append lock.
    /// A too-new journal is never held open, so it is copied from `src` directly.
    ///
    /// # Errors
    /// Any `JournalError`, through `NbmError`'s `From`.
    pub fn export_instance(
        &self,
        src: &std::path::Path,
        dest: &std::path::Path,
    ) -> Result<Exported, JournalError> {
        match &*self.locked() {
            Table::Open(j) => j.export_to(dest),
            Table::TooNew(_) => export_journal(src, dest),
        }
    }

    /// Whether an append to the instance journal failed after writing its line: until the next
    /// start reads the file again, nobody here knows whether that line counts.
    pub fn instance_unsettled(&self) -> bool {
        match &*self.locked() {
            Table::Open(j) => j.is_poisoned(),
            Table::TooNew(_) => false,
        }
    }

    /// Whether the instance journal holds a tombstone for this realm; `None` when it is too
    /// new to read.
    pub fn tombstoned(&self, id: &RealmId) -> Option<bool> {
        match &*self.locked() {
            Table::Open(j) => Some(j.is_tombstoned(&id.to_string())),
            Table::TooNew(_) => None,
        }
    }

    pub fn by_slug(&self, slug: &RealmSlug) -> (Lookup, bool) {
        let guard = self.locked();
        match &*guard {
            Table::Open(j) => {
                let found = j.realms().into_iter().find(|(_, e)| &e.slug == slug);
                let lookup = match found {
                    Some((id, e)) => Lookup::Found(id, e),
                    None if j.is_tombstoned(slug.as_str()) => Lookup::Tombstoned,
                    None => Lookup::Unknown,
                };
                (lookup, false)
            }
            Table::TooNew(m) => {
                let lookup = m
                    .iter()
                    .find(|(_, e)| &e.slug == slug)
                    .map_or(Lookup::Unknown, |(id, e)| Lookup::Found(*id, e.clone()));
                (lookup, true)
            }
        }
    }
}

pub struct Ctx {
    /// Held, before the realm lock, only by what changes state shared between realms (slugs,
    /// gate hosts, the realm set, the registry): `realm.apply`, `realm.tombstone`,
    /// `restore.finalise`, recovery and start-up migration. Every other op takes only its
    /// realm's lock, so one realm's slow work never delays another realm's ops.
    pub config_lock: AsyncMutex<()>,
    pub paths: Paths,
    pub signer: SignerHandle,
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub realms: RealmTable,
    pub locks: RealmLocks,
    pub pool: Pool,
    /// On while start-up work on the stores runs with the socket bound (see `startup`).
    pub starting: crate::startup::Starting,
    /// Interrupted operations that wait for an explicit call (see `recover::Parked`).
    pub parked: crate::recover::Parked,
    /// Realms whose `restore.finalise` runs now, intent written or not: the final flush
    /// leaves them alone.
    pub finalising: std::sync::Mutex<std::collections::BTreeSet<RealmId>>,
    /// Running and recent `export.snapshot` copies (see `export_watch`).
    pub exports: crate::export_watch::Exports,
}

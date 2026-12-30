//! Realm state derivation (contract §9.1) and everything one read of a realm learns on the
//! way. Blocking: callers run it on the store pool.
use crate::ctx::Ctx;
use crate::keys::key_info;
use crate::paths::Paths;
use nbm_journal::witness::{read_gen, read_head};
use nbm_journal::{read_intent, JournalError, JournalFile, Summary};
use nbm_store::stats::{realm_stats, RealmStats};
use nbm_store::{
    meta, read_config, Head, Meta, RealmConfig, RegistryState, StoreError, STORE_SCHEMA,
};
use nbm_types::RealmId;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmState {
    Ready,
    AwaitingFinalise,
    StoreTooNew,
    /// The store is below this binary's schema: start-up migration failed (health: `migration_failed`).
    StoreNotMigrated,
    JournalTooNew,
    /// Admin could not finish reading the store for now: the check that its `-wal` is its
    /// own, the open or the inspection could not complete (an unreadable or slow file).
    /// Reported as `starting`; ops are refused with the retryable `admin_starting`.
    Starting,
}

impl RealmState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::AwaitingFinalise => "awaiting_finalise",
            Self::StoreTooNew => "store_too_new",
            Self::StoreNotMigrated => "store_not_migrated",
            Self::JournalTooNew => "journal_too_new",
            Self::Starting => "starting",
        }
    }
}

/// What one read of a realm found. Fields are `None` where that part could not be read.
#[derive(Debug)]
pub struct Inspection {
    pub state: RealmState,
    /// The store failed the defensive open (health: `store_schema_tampered`).
    pub tampered: bool,
    pub config: Option<RealmConfig>,
    pub meta: Option<Meta>,
    pub stats: Option<RealmStats>,
    pub journal: Option<Summary>,
    /// `None` when the journal can't be checked against the witness head.
    pub journal_head_ok: Option<bool>,
    pub intent: Intent,
    /// Why the store could not be read for now (the realm is then `starting`).
    pub unsettled: Option<String>,
    /// Reads of the store have kept failing for `wal_verdict::UNSETTLED_LIMIT` (health:
    /// `store_unreadable` instead of `store_unsettled`).
    pub unreadable: bool,
    /// A report's time for the stores ran out before this realm's read was done (health:
    /// `store_not_read_in_time`); that says nothing about the store.
    pub late: bool,
    pub missing_assets: Vec<String>,
    /// The realm journal's size in bytes; `None` when it can't be read.
    pub journal_bytes: Option<u64>,
}

/// The realm's intent record, as health reports it (`intent_open`, `intent_unreadable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    None,
    /// An operation is open; its op name.
    Open(String),
    /// Whether one is open is unknown: why the record can't be read, and what fixes it.
    Unreadable {
        why: String,
        fix: &'static str,
    },
    /// Not looked for: the report ran out of time before the record was read.
    Unchecked,
}

impl Intent {
    /// Whether an operation may be open: an unreadable record counts as one.
    #[must_use]
    pub fn open(&self) -> bool {
        *self != Self::None
    }
}

/// Reads the realm's intent record's op ([`Intent`]).
#[must_use]
pub fn intent(witness_dir: &std::path::Path, id: &RealmId) -> Intent {
    match nbm_store::witness::intent_op(witness_dir, id) {
        Ok(None) => Intent::None,
        Ok(Some(op)) => Intent::Open(op),
        Err(e) => Intent::Unreadable {
            why: e.to_string(),
            fix: nbm_store::witness::unreadable_fix(&e),
        },
    }
}

fn witnessed(witness: Option<Head>, read: &JournalRead) -> Option<bool> {
    witness?;
    match read {
        // A realm journal that has vanished no longer extends any witness head.
        Err(JournalError::Io { source, .. }) => {
            (source.kind() == std::io::ErrorKind::NotFound).then_some(false)
        }
        Ok((_, Some(Ok(_)))) => Some(true),
        Err(JournalError::Corrupt { .. })
        | Ok((
            _,
            Some(Err(JournalError::BehindWitness { .. } | JournalError::WitnessMismatch { .. })),
        )) => Some(false),
        _ => None,
    }
}

/// One pass over a realm journal: its summary and, with a witness head, its verdict on it.
type JournalRead = Result<(Summary, Option<Result<Head, JournalError>>), JournalError>;

/// §9.1: the store is not what the witness last saw: the generation differs (or is unreadable),
/// or the store's journal head is not the witness head. Only a journal commit still open
/// (its intent recording the store's head as one of its lines) moves the store past the
/// witness; any other head was not written by admin, and can't tell a live store from an
/// older copy. No head file is only legitimate before the first journal commit.
fn store_is_restored<E>(
    gen: Option<[u8; 32]>,
    witness: &Result<Option<Head>, E>,
    m: &Meta,
    in_open_commit: impl FnOnce(Head) -> bool,
) -> bool {
    if gen != Some(m.data_generation) {
        return true;
    }
    let same = match witness {
        Ok(Some(w)) => m.journal_head == *w,
        Ok(None) => m.journal_head.seq == 0,
        Err(_) => return true,
    };
    let past = witness.as_ref().ok().map_or(0, |w| w.map_or(0, |w| w.seq));
    !same && !(m.journal_head.seq > past && in_open_commit(m.journal_head))
}

/// The open intent records `head` as one of its lines.
pub(crate) fn in_open_commit(paths: &Paths, id: &RealmId, head: Head) -> bool {
    matches!(read_intent(&paths.witness_dir(), id), Ok(Some(rec)) if rec.lines.iter().any(|l| l.head() == head))
}

/// This store is a restore awaiting `restore.finalise` (so start-up must not migrate it).
/// An unreadable generation or head counts as restored.
pub(crate) fn restored(paths: &Paths, id: &RealmId, meta: &Meta) -> bool {
    let witness_dir = paths.witness_dir();
    let gen = read_gen(&witness_dir, id).ok().flatten();
    let open = |h| in_open_commit(paths, id, h);
    store_is_restored(gen, &read_head(&witness_dir, id), meta, open)
}

enum StoreRead {
    Read(Box<(Meta, RealmStats)>),
    TooNew,
    NotMigrated(Box<Meta>),
    /// Not in WAL mode, in a realm awaiting finalise: a snapshot taken by an earlier
    /// version, put back. Finalise puts it in WAL mode.
    PutBackNotWal(Box<Meta>),
    Unreadable {
        tampered: bool,
    },
    /// The store could not be read for now (see [`not_yet`]).
    Unchecked(String),
}

/// Why a read of the store failed for now, or `None` when the failure is a finding about
/// the store (or its absence): an I/O error other than a missing file, a lock or busy wait
/// that ran out, a statement stopped at its time limit, or a file SQLite can't open or read.
fn not_yet(e: &StoreError) -> Option<String> {
    use rusqlite::ErrorCode as C;
    let transient = match e {
        StoreError::Io { source, .. } => source.kind() != std::io::ErrorKind::NotFound,
        StoreError::Sqlite {
            source: rusqlite::Error::SqliteFailure(f, _),
            ..
        } => matches!(
            f.code,
            C::DatabaseBusy
                | C::DatabaseLocked
                | C::SystemIoFailure
                | C::OperationInterrupted
                | C::CannotOpen
                | C::PermissionDenied
        ),
        _ => false,
    };
    transient.then(|| e.to_string())
}

/// A store not in WAL mode is normal only as a put-back snapshot awaiting finalise; in any
/// other realm it is refused like a store that fails its checks.
fn not_wal(paths: &Paths, id: &RealmId) -> StoreRead {
    match nbm_store::to_wal::meta_unless_wal(&paths.store(id), id) {
        Ok(Some(m)) if restored(paths, id, &m) => StoreRead::PutBackNotWal(Box::new(m)),
        Ok(Some(_)) | Err(StoreError::Tampered(_) | StoreError::SymlinkedPath(_)) => {
            StoreRead::Unreadable { tampered: true }
        }
        Err(StoreError::TooNew(_)) => StoreRead::TooNew,
        // Switched to WAL mode since the open: read again on the next inspection.
        Ok(None) => StoreRead::Unchecked("the store changed journal mode during the check".into()),
        Err(e) => not_yet(&e).map_or(
            StoreRead::Unreadable { tampered: false },
            StoreRead::Unchecked,
        ),
    }
}

/// A realm's "store could not be checked" line is written at most this often (seconds).
const UNSETTLED_LOG_EVERY_SECS: i64 = 60;
/// When each realm's "store could not be checked" line was last written.
static UNSETTLED_LOGGED: std::sync::Mutex<std::collections::BTreeMap<RealmId, i64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Logs why `id`'s store could not be checked, at most once a minute per realm.
fn log_unsettled(id: &RealmId, why: &str, now: i64) {
    let mut logged = UNSETTLED_LOGGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match logged.get(id) {
        Some(at) if now.saturating_sub(*at) < UNSETTLED_LOG_EVERY_SECS => {}
        _ => {
            logged.insert(*id, now);
            eprintln!(
                "admin: the store of {id} could not be checked, so the realm reports starting and its ops are refused for a retry: {why}"
            );
        }
    }
}

/// [`read_once`], noting for how long reads of the store have kept failing: the flag is
/// whether that is past `wal_verdict::UNSETTLED_LIMIT`.
fn read_store(paths: &Paths, id: &RealmId, now: i64, roles: &[&str]) -> (StoreRead, bool) {
    let path = paths.store(id);
    match read_once(paths, id, now, roles) {
        // A report that ran out of time learnt nothing about the store.
        read @ StoreRead::Unchecked(_) if report_over() => (read, false),
        StoreRead::Unchecked(why) => {
            log_unsettled(id, &why, now);
            let long = crate::wal_verdict::read_failed(&path);
            (StoreRead::Unchecked(why), long)
        }
        read => {
            crate::wal_verdict::read_finished(&path);
            (read, false)
        }
    }
}

fn read_once(paths: &Paths, id: &RealmId, now: i64, roles: &[&str]) -> StoreRead {
    // `open_checked` refuses a `-wal` beside a put-back store before anything opens the
    // store (`Tampered`); a check that could not read the main file steadily decides nothing
    // (`Unchecked`), and a missing store is a finding, as below.
    // Below this binary's schema the stats queries would fail on missing columns, so the
    // schema is checked first and the realm is not ready until a migration succeeds.
    let opened = crate::wal_verdict::open_checked(paths, id).and_then(|store| {
        store.read_tx(|tx| {
            let m = meta::get(tx)?;
            if m.store_schema < STORE_SCHEMA {
                return Ok(Err(Box::new(m)));
            }
            Ok(Ok(Box::new((m, realm_stats(tx, now, roles)?))))
        })
    });
    match opened {
        Err(StoreError::NotWal(_)) => not_wal(paths, id),
        Ok(Ok(read)) => StoreRead::Read(read),
        Ok(Err(m)) => StoreRead::NotMigrated(m),
        Err(StoreError::TooNew(_)) => StoreRead::TooNew,
        Err(StoreError::Tampered(_) | StoreError::SymlinkedPath(_)) => {
            StoreRead::Unreadable { tampered: true }
        }
        Err(e) => not_yet(&e).map_or(
            StoreRead::Unreadable { tampered: false },
            StoreRead::Unchecked,
        ),
    }
}

thread_local! {
    /// When the report reading on this thread must be done (see [`for_report`]).
    static REPORT_END: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

fn report_over() -> bool {
    REPORT_END
        .with(std::cell::Cell::get)
        .is_some_and(|end| std::time::Instant::now() >= end)
}

/// [`inspect`] for a report that must be done by `end`: `None` when no time is left, and a
/// read that `end` cut short is `late`, kept out of the store's failed-read count.
#[must_use]
pub fn for_report(end: std::time::Instant, f: impl FnOnce() -> Inspection) -> Option<Inspection> {
    let left = end
        .checked_duration_since(std::time::Instant::now())
        .filter(|l| !l.is_zero())?;
    REPORT_END.with(|c| c.set(Some(end)));
    let mut out = nbm_store::within(left, f);
    REPORT_END.with(|c| c.set(None));
    out.late = std::time::Instant::now() >= end && out.unsettled.take().is_some();
    Some(out)
}

/// The most one inspection of a realm may spend on its store, every statement and lock wait
/// together. An honest store of any supported size is read well within it; past it the
/// realm reads as `starting` (`store_unsettled`) for that inspection.
pub const INSPECT_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

/// Reads everything about one realm and derives its state, within [`INSPECT_BUDGET`].
/// `instance_too_new` makes every realm `journal_too_new` without touching its files.
#[must_use]
pub fn inspect(paths: &Paths, id: &RealmId, instance_too_new: bool, now: i64) -> Inspection {
    nbm_store::within(INSPECT_BUDGET, || {
        inspect_unbounded(paths, id, instance_too_new, now)
    })
}

impl Inspection {
    /// An inspection that read nothing, with `state`.
    #[must_use]
    pub fn unread(state: RealmState) -> Self {
        Self {
            state,
            tampered: false,
            config: None,
            meta: None,
            stats: None,
            journal: None,
            journal_head_ok: None,
            intent: Intent::None,
            unsettled: None,
            unreadable: false,
            late: false,
            missing_assets: Vec::new(),
            journal_bytes: None,
        }
    }
}

fn inspect_unbounded(paths: &Paths, id: &RealmId, instance_too_new: bool, now: i64) -> Inspection {
    let mut out = Inspection::unread(RealmState::Ready);
    // First: whatever else can't be read, health never reports "no intent" without looking.
    let witness_dir = paths.witness_dir();
    out.intent = intent(&witness_dir, id);
    if instance_too_new {
        out.state = RealmState::JournalTooNew;
        return out;
    }
    let witness = read_head(&witness_dir, id);
    let w = witness.as_ref().ok().copied().flatten();
    let read = JournalFile::summarise_against(&paths.realm_journal(id), w);
    if matches!(read, Err(JournalError::TooNew { .. })) {
        out.state = RealmState::JournalTooNew;
        return out;
    }
    out.journal_head_ok = witnessed(w, &read);
    out.journal = read.ok().map(|(s, _)| s);
    out.journal_bytes = crate::quota::journal_bytes(paths, id).ok();
    out.config = read_config(&paths.config(id), id).ok();
    if let Some(cfg) = &out.config {
        out.missing_assets = cfg
            .realm
            .brand
            .image_hashes()
            .into_iter()
            .filter(|h| !nbm_store::assets::path(&paths.config_dir(), id, h).exists())
            .map(|h| h.as_str().to_owned())
            .collect();
    }
    // Anything but exactly the stored generation (missing, malformed, different) is a restore.
    let gen = read_gen(&witness_dir, id).ok().flatten();
    // A configuration with no usable key set can't serve tokens, and health could not report
    // such a realm as ready (contract §6.16 forbids a null `active_kid` there).
    let keyless = out.config.as_ref().is_some_and(|c| key_info(c).is_err());
    let mut awaiting = out.config.is_none() || gen.is_none() || keyless;
    let roles: Vec<&str> = out
        .config
        .iter()
        .flat_map(|c| c.roles.iter().map(|r| r.name.as_str()))
        .collect();
    let (read, unreadable) = read_store(paths, id, now, &roles);
    match read {
        StoreRead::TooNew => {
            out.state = RealmState::StoreTooNew;
            return out;
        }
        StoreRead::NotMigrated(m) => {
            // A restored older store waits for finalise, which migrates it.
            out.state = if restored(paths, id, &m) {
                RealmState::AwaitingFinalise
            } else {
                RealmState::StoreNotMigrated
            };
            out.meta = Some(*m);
            return out;
        }
        StoreRead::PutBackNotWal(m) => {
            out.state = RealmState::AwaitingFinalise;
            out.meta = Some(*m);
            return out;
        }
        StoreRead::Unchecked(why) => {
            out.state = RealmState::Starting;
            out.unsettled = Some(why);
            out.unreadable = unreadable;
            return out;
        }
        StoreRead::Unreadable { tampered } => {
            out.tampered = tampered;
            awaiting = true;
        }
        StoreRead::Read(read) => {
            let (meta, stats) = *read;
            let open = |h| in_open_commit(paths, id, h);
            awaiting |= store_is_restored(gen, &witness, &meta, open);
            out.meta = Some(meta);
            out.stats = Some(stats);
        }
    }
    if awaiting {
        out.state = RealmState::AwaitingFinalise;
    }
    out
}

/// The state the registry gives a realm that has a configuration file, which is how front
/// learns it: `journal_too_new` when the realm journal holds a line newer than this binary
/// reads, otherwise `ready`. (Front refuses a store that is too new, or restored, itself.)
pub(crate) fn registry_state(paths: &Paths, id: &RealmId) -> RegistryState {
    match JournalFile::summarise(&paths.realm_journal(id)) {
        Err(JournalError::TooNew { .. }) => RegistryState::JournalTooNew,
        _ => RegistryState::Ready,
    }
}

/// The state of one realm, read on the store pool.
pub async fn derive_state(ctx: &Ctx, realm_id: &RealmId) -> RealmState {
    let (paths, id, now) = (ctx.paths.clone(), *realm_id, ctx.clock.now());
    let too_new = ctx.realms.all().1;
    ctx.pool
        .run_read(move || inspect(&paths, &id, too_new, now).state)
        .await
}

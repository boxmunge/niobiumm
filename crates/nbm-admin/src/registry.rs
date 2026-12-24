//! The derived registry (spec §2.2) and the gate-host ownership view it shares with
//! `realm.apply`. Both come from the configuration files only, never from a store; a known
//! realm without a configuration file contributes the gate hosts of its journal's last
//! `realm.applied`.
use crate::paths::Paths;
use crate::set_aside::Aside;
use nbm_journal::{JournalFile, RealmEntry};
use nbm_store::{read_config, PendingRealm, RealmConfig, Registry, RegistryState};
use nbm_types::{ErrorCode, Host, NbmError, RealmId, RealmSlug};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// The registry for the known realms: configured realms take the state
/// [`crate::state::registry_state`] derives, the others their pending state. A realm in
/// `aside`, the realms admin holds aside at start-up (`crate::startup::Starting::aside`, not
/// the set-aside file, which may not have been written), reads `awaiting_finalise`, so front
/// serves its maintenance page and stages nothing for it.
fn derive(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    aside: &Aside,
) -> Result<Registry, NbmError> {
    let (configs, pending) = known(paths, realms, None)?;
    let mut reg = Registry::build(&configs, &pending)?;
    for c in &configs {
        let id = c.realm.realm_id;
        let state = if aside.contains_key(&id) {
            RegistryState::AwaitingFinalise
        } else {
            crate::state::registry_state(paths, &id)
        };
        if state != RegistryState::Ready {
            reg.set_state(&id, state);
        }
    }
    Ok(reg)
}

/// What the configuration directory (and, for realms without a file, the journal) says
/// about every known realm.
///
/// # Errors
/// `conflict` naming a realm whose gate hosts can't be determined (no readable
/// configuration and no readable journal): guessing "none" would let another realm claim
/// its hosts.
fn known(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    except: Option<&RealmId>,
) -> Result<(Vec<RealmConfig>, Vec<PendingRealm>), NbmError> {
    let (mut configs, mut pending) = (Vec::new(), Vec::new());
    for (id, entry) in realms.iter().filter(|(id, _)| Some(*id) != except) {
        match read_config(&paths.config(id), id) {
            Ok(c) => configs.push(c),
            Err(_) => pending.push(PendingRealm {
                realm_id: *id,
                slug: entry.slug.clone(),
                auth_host: entry.auth_host.clone(),
                gate_hosts: journal_gate_hosts(paths, id).map_err(|why| {
                    NbmError::new(
                        ErrorCode::Conflict,
                        None,
                        format!(
                            "The gate hosts of realm {} can't be determined: its configuration is unreadable and {why}.",
                            entry.slug
                        ),
                        "Restore and finalise that realm first; until then no realm can take on new gate routes.",
                    )
                })?,
                state: RegistryState::AwaitingFinalise,
            }),
        }
    }
    Ok((configs, pending))
}

fn journal_gate_hosts(paths: &Paths, id: &RealmId) -> Result<Vec<Host>, String> {
    let cfg = match JournalFile::last_applied_config(&paths.realm_journal(id)) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return Ok(Vec::new()),
        Err(e) => return Err(format!("its journal can't be read ({e})")),
    };
    let Some(routes) = cfg.get("gate_routes").and_then(|r| r.as_array()) else {
        return Err("its journal's last realm.applied has no gate_routes list".into());
    };
    routes
        .iter()
        .map(|r| {
            r.get("host")
                .and_then(|h| h.as_str())
                .and_then(|h| Host::parse(h).ok())
                .ok_or_else(|| {
                    "its journal's last realm.applied has a malformed gate route".to_owned()
                })
        })
        .collect()
}

/// The hosts the realms other than `except` hold: gate hosts (one realm each) and auth hosts.
#[derive(Debug, Default, Clone)]
pub struct Claims {
    pub gate: BTreeMap<Host, RealmSlug>,
    pub auth: BTreeMap<Host, RealmSlug>,
}

impl Claims {
    /// Why a realm whose auth host is `own_auth` can't have gate routes on `host`, if it can't:
    /// a gate host belongs to one realm and is never any realm's auth host.
    #[must_use]
    pub fn gate_host_refusal(&self, host: &Host, own_auth: &Host) -> Option<String> {
        if let Some(slug) = self.gate.get(host) {
            return Some(format!(
                "The gate host {host} already has gate routes in realm {slug}; a gate host belongs to one realm."
            ));
        }
        if host == own_auth {
            return Some(format!(
                "The gate host {host} is this realm's own auth host."
            ));
        }
        self.auth.get(host).map(|slug| {
            format!("The gate host {host} is the auth host of realm {slug}; an auth host never carries gate routes.")
        })
    }
}

/// What every realm other than `except` holds, from its configuration file (or journal) and
/// from the target of any operation of its still open: a host an unfinished operation is about
/// to claim already counts.
///
/// # Errors
/// `conflict` when some other realm's hosts can't be determined.
pub fn other_claims(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    except: Option<&RealmId>,
) -> Result<Claims, NbmError> {
    let (configs, pending) = known(paths, realms, except)?;
    let mut claims = Claims::default();
    for c in configs {
        add_config(&mut claims, &c);
    }
    for p in pending {
        claims.auth.insert(p.auth_host, p.slug.clone());
        claims
            .gate
            .extend(p.gate_hosts.into_iter().map(|h| (h, p.slug.clone())));
    }
    let witness = paths.witness_dir();
    for id in crate::recover::open_intents(&witness)?
        .iter()
        .filter(|id| Some(*id) != except)
    {
        let unreadable = |why: String| {
            NbmError::new(
                ErrorCode::Conflict,
                None,
                format!("The unfinished operation of realm {id} can't be read ({why}), so the hosts it claims are unknown."),
                "Let admin finish or discard that operation first; until then no realm can take on new gate routes.",
            )
        };
        let rec = nbm_journal::read_intent(&witness, id).map_err(|e| unreadable(e.to_string()))?;
        if let Some(target) = rec.and_then(|r| r.target_config) {
            let cfg: RealmConfig =
                serde_json::from_value(target).map_err(|e| unreadable(e.to_string()))?;
            add_config(&mut claims, &cfg);
        }
    }
    Ok(claims)
}

fn add_config(claims: &mut Claims, c: &RealmConfig) {
    let slug = &c.realm.slug;
    claims.auth.insert(c.realm.auth_host.clone(), slug.clone());
    claims
        .gate
        .extend(c.gate_routes.iter().map(|r| (r.host.clone(), slug.clone())));
}

/// Rebuilds and writes `config/registry.json` for the known realms, with those in `aside`
/// held aside.
///
/// # Errors
/// `conflict` when two realms claim a slug or gate host (the old registry is kept), or
/// `internal` when the file can't be written.
pub(crate) fn rebuild(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    aside: &Aside,
) -> Result<(), NbmError> {
    write(paths, &derive(paths, realms, aside)?)
}

fn write(paths: &Paths, reg: &Registry) -> Result<(), NbmError> {
    nbm_store::write_registry(&paths.config_dir(), reg).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{}/registry.json: {e}", paths.config_dir().display()),
            "Check the config directory permissions and disk space; admin rebuilds the registry on its next apply.",
        )
    })
}

/// With an instance journal too new for this binary, the existing registry is the only
/// realm set admin has: every realm in it is marked `journal_too_new`, so front serves none
/// of them. No registry file is left as it is.
///
/// # Errors
/// `internal` when the registry exists but can't be read or written.
pub fn mark_all_too_new(paths: &Paths) -> Result<(), NbmError> {
    let dir = paths.config_dir();
    if !dir.join("registry.json").exists() {
        return Ok(());
    }
    let mut reg = nbm_store::read_registry(&dir)?;
    reg.set_all(RegistryState::JournalTooNew);
    write(paths, &reg)
}

/// The tick's registry check (spec §2.6): rebuilds `registry.json` when it differs from what
/// the configuration files say, or can't be read. Returns whether it was rewritten.
///
/// # Errors
/// As [`rebuild`].
pub(crate) fn refresh(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    aside: &Aside,
) -> Result<bool, NbmError> {
    let want = derive(paths, realms, aside)?;
    if nbm_store::read_registry(&paths.config_dir()).is_ok_and(|have| have == want) {
        return Ok(false);
    }
    write(paths, &want).map(|()| true)
}

/// Why the registry `front` reads may still give a realm held aside `ready`, per
/// configuration directory: set by every rebuild (ops, the tick, start-up), cleared by one
/// that succeeds or whose fallback marking does.
static STALE: Mutex<BTreeMap<PathBuf, String>> = Mutex::new(BTreeMap::new());

fn stale_map() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, String>> {
    STALE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Why a realm held aside may still read ready to front, while so (`health`).
pub(crate) fn stale(paths: &Paths) -> Option<String> {
    stale_map().get(&paths.config_dir()).cloned()
}

fn record(paths: &Paths, why: Option<String>) -> Option<String> {
    let mut m = stale_map();
    match &why {
        Some(w) => m.insert(paths.config_dir(), w.clone()),
        None => m.remove(&paths.config_dir()),
    };
    why
}

/// Rebuilds the registry after an op that already happened: a failure is logged, never
/// returned, because the op stands (spec §2.2 keeps the old registry). Returns (and keeps for
/// `health`, [`stale`]) why a realm held aside may still read ready to front, when it may
/// ([`mark_aside_after`]).
pub(crate) fn rebuild_logged(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    aside: &Aside,
) -> Option<String> {
    let why = match rebuild(paths, realms, aside) {
        Ok(()) => None,
        Err(e) => {
            eprintln!("admin: registry not rebuilt, the previous one is kept: {e}");
            mark_aside_after(paths, aside, &e)
        }
    };
    record(paths, why)
}

/// The tick's [`refresh`], keeping why a realm held aside may still read ready ([`stale`]).
/// Returns whether the registry was rewritten.
pub(crate) fn refresh_logged(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    aside: &Aside,
) -> bool {
    match refresh(paths, realms, aside) {
        Ok(changed) => {
            record(paths, None);
            changed
        }
        Err(e) => {
            eprintln!("admin: tick: the registry was not rebuilt, the previous one is kept: {e}");
            record(paths, mark_aside_after(paths, aside, &e));
            false
        }
    }
}

/// After a rebuild failed with `failed`: in the registry as it is, marks the realms held
/// aside `awaiting_finalise`, so front serves none of them, and gives a configured realm
/// marked so earlier but no longer held aside its derived state again. Returns why a realm
/// held aside may still read ready, when that also failed.
pub(crate) fn mark_aside_after(paths: &Paths, aside: &Aside, failed: &NbmError) -> Option<String> {
    let dir = paths.config_dir();
    let marked = if dir.join("registry.json").symlink_metadata().is_err() {
        Ok(false)
    } else {
        nbm_store::read_registry(&dir).and_then(|mut reg| {
            let before = reg.clone();
            for id in aside.keys() {
                reg.set_state(id, RegistryState::AwaitingFinalise);
            }
            let released: Vec<RealmId> = reg
                .slugs
                .values()
                .filter(|e| {
                    e.state == RegistryState::AwaitingFinalise
                        && !aside.contains_key(&e.realm_id)
                        && read_config(&paths.config(&e.realm_id), &e.realm_id).is_ok()
                })
                .map(|e| e.realm_id)
                .collect();
            for id in &released {
                reg.set_state(id, crate::state::registry_state(paths, id));
            }
            if reg == before {
                return Ok(false);
            }
            write(paths, &reg).map(|()| true)
        })
    };
    match marked {
        Ok(changed) => {
            if changed {
                eprintln!("admin: the previous registry now marks the realms held aside awaiting_finalise, and only those");
            }
            None
        }
        Err(m) => {
            let why = format!(
                "{}; marking the realms held aside in the previous registry failed too: {}",
                failed.message, m.message
            );
            eprintln!("admin: front may still serve a realm held aside: {why}");
            Some(why)
        }
    }
}

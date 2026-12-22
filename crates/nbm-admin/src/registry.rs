//! The derived registry (spec §2.2) and the gate-host ownership view it shares with
//! `realm.apply`. Both come from the configuration files only, never from a store; a known
//! realm without a configuration file contributes the gate hosts of its journal's last
//! `realm.applied`.
use crate::paths::Paths;
use nbm_journal::{JournalFile, RealmEntry};
use nbm_store::{read_config, PendingRealm, RealmConfig, Registry, RegistryState};
use nbm_types::{ErrorCode, Host, NbmError, RealmId, RealmSlug};
use std::collections::BTreeMap;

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

/// Every gate host that a realm other than `except` has routes on, with that realm's slug.
///
/// # Errors
/// `conflict` when some other realm's gate hosts can't be determined.
pub fn other_gate_hosts(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    except: Option<&RealmId>,
) -> Result<BTreeMap<Host, RealmSlug>, NbmError> {
    let (configs, pending) = known(paths, realms, except)?;
    let from_configs = configs.into_iter().flat_map(|c| {
        let slug = c.realm.slug.clone();
        c.gate_routes
            .into_iter()
            .map(move |r| (r.host, slug.clone()))
    });
    let from_pending = pending.into_iter().flat_map(|p| {
        let slug = p.slug.clone();
        p.gate_hosts.into_iter().map(move |h| (h, slug.clone()))
    });
    Ok(from_configs.chain(from_pending).collect())
}

/// Rebuilds and writes `config/registry.json` for the known realms.
///
/// # Errors
/// `conflict` when two realms claim a slug or gate host (the old registry is kept), or
/// `internal` when the file can't be written.
pub fn rebuild(paths: &Paths, realms: &BTreeMap<RealmId, RealmEntry>) -> Result<(), NbmError> {
    let (configs, pending) = known(paths, realms, None)?;
    let reg = Registry::build(&configs, &pending)?;
    nbm_store::write_registry(&paths.config_dir(), &reg).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{}/registry.json: {e}", paths.config_dir().display()),
            "Check the config directory permissions and disk space; admin rebuilds the registry on its next apply.",
        )
    })
}

/// The tick's registry check (spec §2.6): rebuilds `registry.json` when it differs from what
/// the configuration files say, or can't be read. Returns whether it was rewritten.
///
/// # Errors
/// As [`rebuild`].
pub fn refresh(paths: &Paths, realms: &BTreeMap<RealmId, RealmEntry>) -> Result<bool, NbmError> {
    let (configs, pending) = known(paths, realms, None)?;
    let want = Registry::build(&configs, &pending)?;
    if nbm_store::read_registry(&paths.config_dir()).is_ok_and(|have| have == want) {
        return Ok(false);
    }
    rebuild(paths, realms).map(|()| true)
}

/// Rebuilds the registry after an op that already happened: a failure is logged, never
/// returned, because the op stands (spec §2.2 keeps the old registry).
pub fn rebuild_logged(paths: &Paths, realms: &BTreeMap<RealmId, RealmEntry>) {
    if let Err(e) = rebuild(paths, realms) {
        eprintln!("admin: registry not rebuilt, the previous one is kept: {e}");
    }
}

//! The derived registry, `config/registry.json` (spec §2.2): slug to realm, gate host to realm.
use crate::config::{read_regular, FILE_MODE};
use nbm_types::fsutil::atomic_write;
use nbm_types::{canonical_json, ErrorCode, Host, NbmError, RealmId, RealmSlug};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use crate::config::RealmConfig;

const FILE: &str = "registry.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryState {
    Ready,
    AwaitingFinalise,
    StoreTooNew,
    JournalTooNew,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEntry {
    pub realm_id: RealmId,
    pub auth_host: Host,
    pub state: RegistryState,
}

/// A known realm that has no configuration file (spec §2.2), described from the journals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRealm {
    pub realm_id: RealmId,
    pub slug: RealmSlug,
    pub auth_host: Host,
    pub gate_hosts: Vec<Host>,
    pub state: RegistryState,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub slugs: BTreeMap<RealmSlug, RegistryEntry>,
    pub gate_hosts: BTreeMap<Host, RealmId>,
}

fn conflict(message: String) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        None,
        message,
        "The configuration files disagree (tampering?); restore the named realm from a snapshot.",
    )
}

struct Row<'a> {
    realm_id: &'a RealmId,
    slug: &'a RealmSlug,
    auth_host: &'a Host,
    gate_hosts: Vec<&'a Host>,
    state: RegistryState,
}

impl Registry {
    /// Builds the registry for every known realm. Configured realms are `ready`; `pending`
    /// ones carry their own state.
    ///
    /// # Errors
    /// `conflict` naming both realms when a slug or a gate host belongs to two of them, or a
    /// realm appears twice.
    pub fn build(configs: &[RealmConfig], pending: &[PendingRealm]) -> Result<Self, NbmError> {
        let rows = configs
            .iter()
            .map(|c| Row {
                realm_id: &c.realm.realm_id,
                slug: &c.realm.slug,
                auth_host: &c.realm.auth_host,
                gate_hosts: c.gate_routes.iter().map(|r| &r.host).collect(),
                state: RegistryState::Ready,
            })
            .chain(pending.iter().map(|p| Row {
                realm_id: &p.realm_id,
                slug: &p.slug,
                auth_host: &p.auth_host,
                gate_hosts: p.gate_hosts.iter().collect(),
                state: p.state,
            }));
        let mut reg = Self::default();
        let mut seen = BTreeSet::new();
        for row in rows {
            if !seen.insert(row.realm_id) {
                return Err(conflict(format!(
                    "Realm {} appears twice in the registry input",
                    row.realm_id
                )));
            }
            let entry = RegistryEntry {
                realm_id: *row.realm_id,
                auth_host: row.auth_host.clone(),
                state: row.state,
            };
            if let Some(other) = reg.slugs.insert(row.slug.clone(), entry) {
                return Err(conflict(format!(
                    "Realms {} and {} both claim the slug {}",
                    other.realm_id, row.realm_id, row.slug
                )));
            }
            for host in row.gate_hosts {
                match reg.gate_hosts.insert(host.clone(), *row.realm_id) {
                    Some(other) if &other != row.realm_id => {
                        return Err(conflict(format!(
                            "Realms {other} and {} both claim the gate host {host}",
                            row.realm_id
                        )));
                    }
                    _ => {}
                }
            }
        }
        if let Some((host, owner)) = reg
            .gate_hosts
            .iter()
            .find(|(h, _)| reg.slugs.values().any(|e| &e.auth_host == *h))
        {
            return Err(conflict(format!(
                "The host {host} is realm {owner}'s gate host and also an auth host"
            )));
        }
        Ok(reg)
    }

    /// Sets the state of realm `id`'s entry. Returns whether the registry lists it.
    pub fn set_state(&mut self, id: &RealmId, state: RegistryState) -> bool {
        let mut found = false;
        for e in self.slugs.values_mut().filter(|e| &e.realm_id == id) {
            e.state = state;
            found = true;
        }
        found
    }

    /// Sets the state of every entry.
    pub fn set_all(&mut self, state: RegistryState) {
        for e in self.slugs.values_mut() {
            e.state = state;
        }
    }
}

/// Writes `<dir>/registry.json` atomically as canonical JSON, mode 0640.
///
/// # Errors
/// Any I/O error; the previous file is left untouched.
pub fn write_registry(dir: &Path, reg: &Registry) -> io::Result<()> {
    let v = serde_json::to_value(reg).map_err(io::Error::other)?;
    atomic_write(&dir.join(FILE), &canonical_json(&v), FILE_MODE)
}

/// Reads `<dir>/registry.json` (refuses a symbolic link or a file over 4 MiB).
///
/// # Errors
/// `realm_not_ready` when it doesn't parse, `internal` on I/O failure; messages name the file.
pub fn read_registry(dir: &Path) -> Result<Registry, NbmError> {
    let path = dir.join(FILE);
    let bytes = read_regular(&path)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        NbmError::new(
            ErrorCode::RealmNotReady,
            None,
            format!("{}: {e}", path.display()),
            "Let admin rebuild it on its next tick.",
        )
    })
}

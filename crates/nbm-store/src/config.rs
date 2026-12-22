//! The realm configuration, `config/<realm_id>.json` (spec §2.2, §3.2). `admin` writes it;
//! `front` reads it. It is canonical JSON, mode 0640.
use crate::limits::{Effective, Limits};
use nbm_jws::PublicJwk;
use nbm_types::fsutil::atomic_write;
use nbm_types::{
    canonical_json, Brand, ClientId, ErrorCode, Host, Label, NbmError, RealmId, RealmSlug,
    RedirectUri, RoleName, RouteId, Sha256Hex,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read};
use std::path::Path;

/// Files in the config directory are group-readable, never world-readable.
pub(crate) const FILE_MODE: u32 = 0o640;
/// The largest config or registry file `read_config` will parse.
pub(crate) const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSettings {
    pub realm_id: RealmId,
    pub slug: RealmSlug,
    pub auth_host: Host,
    pub issuer: String,
    pub display_name: String,
    pub idle_seconds: u64,
    pub absolute_seconds: u64,
    pub brand: Brand,
    pub revision: u64,
    pub created_at: u64,
    /// Only what the owner set; absent when unused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
}

impl RealmSettings {
    /// The realm's abuse limits with defaults filled in.
    #[must_use]
    pub fn effective_limits(&self) -> Effective {
        self.limits
            .as_ref()
            .map_or_else(|| Limits::default().effective(), Limits::effective)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleState {
    Active,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleEntry {
    pub name: RoleName,
    pub state: RoleState,
    pub disabled_at: Option<u64>,
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    App,
    Gate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientEntry {
    pub client_id: ClientId,
    /// The app client's label; `None` for the gate client, which has none.
    pub label: Option<Label>,
    pub kind: ClientKind,
    /// SHA-256 of the secret as 64 lowercase hex digits; `None` for the gate client.
    pub secret_hash: Option<Sha256Hex>,
    pub prev_secret_hash: Option<Sha256Hex>,
    pub prev_valid_until: Option<u64>,
    pub secret_rotated_at: Option<u64>,
    pub secrets_invalidated: bool,
    pub redirect_uris: Vec<RedirectUri>,
    pub post_logout_redirect_uris: Vec<RedirectUri>,
    pub allowed_roles: Vec<RoleName>,
    /// App-mediated enrolment settings; absent when unused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolment: Option<EnrolmentCfg>,
}

/// What a client may do through `/enrol`: the roles it may grant and whether it may hint a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolmentCfg {
    pub roles: Vec<RoleName>,
    pub name_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRouteEntry {
    pub host: Host,
    pub route_id: RouteId,
    pub client_id: ClientId,
    pub roles: Vec<RoleName>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    Next,
    Active,
    Retiring,
    Retired,
}

/// A signing key's public half and its lifecycle times. Public keys only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    pub kid: String,
    pub public_jwk: PublicJwk,
    pub state: KeyState,
    pub created_at: u64,
    pub activated_at: Option<u64>,
    pub retiring_at: Option<u64>,
    pub retired_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    pub realm: RealmSettings,
    pub roles: Vec<RoleEntry>,
    pub clients: Vec<ClientEntry>,
    pub gate_routes: Vec<GateRouteEntry>,
    pub keys: Vec<KeyEntry>,
}

impl RealmConfig {
    /// The file name for `realm_id` inside the config directory.
    #[must_use]
    pub fn file_name(realm_id: &RealmId) -> String {
        format!("{realm_id}.json")
    }

    /// The configuration as `realm.applied` carries it (spec §4.2): no secret hashes and no keys.
    ///
    /// # Errors
    /// `internal` if the configuration can't be serialised.
    pub fn journal_view(&self) -> Result<Value, NbmError> {
        let mut v = canonical_value(self)?;
        if let Some(o) = v.as_object_mut() {
            o.remove("keys");
        }
        if let Some(clients) = v.get_mut("clients").and_then(Value::as_array_mut) {
            for c in clients.iter_mut().filter_map(Value::as_object_mut) {
                c.remove("secret_hash");
                c.remove("prev_secret_hash");
            }
        }
        Ok(v)
    }

    /// The inverse of `journal_view`: `keys` is empty and every client's secret hashes are
    /// `None`.
    ///
    /// # Errors
    /// `internal` when the view doesn't deserialise (unknown fields are refused).
    pub fn from_journal_view(v: &Value) -> Result<Self, NbmError> {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            o.insert("keys".into(), Value::Array(Vec::new()));
        }
        if let Some(clients) = v.get_mut("clients").and_then(Value::as_array_mut) {
            for c in clients.iter_mut().filter_map(Value::as_object_mut) {
                c.insert("secret_hash".into(), Value::Null);
                c.insert("prev_secret_hash".into(), Value::Null);
            }
        }
        serde_json::from_value(v).map_err(|e| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!("the journal's configuration doesn't parse: {e}"),
                "Report this as a bug.",
            )
        })
    }
}

fn canonical_value<T: Serialize>(t: &T) -> Result<Value, NbmError> {
    serde_json::to_value(t).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("The configuration could not be serialised: {e}"),
            "Report this as a bug.",
        )
    })
}

/// Writes `<dir>/<realm_id>.json` atomically as canonical JSON, mode 0640.
///
/// # Errors
/// Any I/O error; the previous file is left untouched.
pub fn write_config(dir: &Path, cfg: &RealmConfig) -> io::Result<()> {
    let bytes = canonical_json(&canonical_value(cfg).map_err(io::Error::other)?);
    atomic_write(
        &dir.join(RealmConfig::file_name(&cfg.realm.realm_id)),
        &bytes,
        FILE_MODE,
    )
}

fn refuse(path: &Path, code: ErrorCode, why: impl std::fmt::Display, fix: &str) -> NbmError {
    NbmError::new(code, None, format!("{}: {why}", path.display()), fix)
}

/// Reads a small regular file: refuses symbolic links, non-files and anything over 4 MiB.
pub(crate) fn read_regular(path: &Path) -> Result<Vec<u8>, NbmError> {
    let io_err = |e: io::Error| {
        refuse(
            path,
            ErrorCode::Internal,
            e,
            "Check that the config directory is mounted and readable.",
        )
    };
    let meta = std::fs::symlink_metadata(path).map_err(io_err)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(refuse(
            path,
            ErrorCode::RealmNotReady,
            "is a symbolic link or not a regular file; refusing to read it",
            "Replace it with a regular file written by admin.",
        ));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(too_big(path));
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .map_err(io_err)?
        .take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if u64::try_from(buf.len()).map_or(true, |n| n > MAX_FILE_BYTES) {
        return Err(too_big(path));
    }
    Ok(buf)
}

fn too_big(path: &Path) -> NbmError {
    refuse(
        path,
        ErrorCode::RealmNotReady,
        format!("is larger than 4 MiB ({MAX_FILE_BYTES} bytes); refusing to read it"),
        "Let admin rewrite it on its next tick.",
    )
}

/// Exactly one gate client, with no label and no secret; every app client has a label,
/// unique in the realm (spec §3.2).
fn check_clients(cfg: &RealmConfig) -> Result<(), String> {
    let mut labels = std::collections::BTreeSet::new();
    let mut gates = 0usize;
    for c in &cfg.clients {
        if let Some(role) = c
            .enrolment
            .iter()
            .flat_map(|e| &e.roles)
            .find(|r| !c.allowed_roles.contains(r))
        {
            return Err(format!(
                "client {} may enrol role {role} but is not allowed to carry it",
                c.client_id
            ));
        }
        match (c.kind, &c.label) {
            (ClientKind::App, Some(l)) => {
                if !labels.insert(l) {
                    return Err(format!("two clients are labelled {l}"));
                }
            }
            (ClientKind::Gate, None) if c.secret_hash.is_none() && c.prev_secret_hash.is_none() => {
                gates = gates.saturating_add(1);
            }
            _ => {
                return Err(format!(
                    "client {} has the wrong label or secret for its kind",
                    c.client_id
                ))
            }
        }
    }
    if gates == 1 {
        Ok(())
    } else {
        Err(format!(
            "it has {gates} gate clients; exactly one is required"
        ))
    }
}

/// Reads and validates a realm configuration, which must belong to `expect`.
///
/// # Errors
/// `realm_not_ready` (unparseable, unknown field, bad brand, wrong realm, symlink, too big) or
/// `internal` (I/O). Every message names the file.
pub fn read_config(path: &Path, expect: &RealmId) -> Result<RealmConfig, NbmError> {
    let bad = |why: String| {
        refuse(
            path,
            ErrorCode::RealmNotReady,
            why,
            "Let admin rewrite it on its next tick, or restore the realm from a snapshot.",
        )
    };
    let bytes = read_regular(path)?;
    let mut value: Value = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    let brand = value
        .pointer("/realm/brand")
        .map(|b| Brand::from_value(b, "/realm/brand"))
        .transpose()
        .map_err(|e| bad(e.to_string()))?;
    if let (Some(brand), Some(slot)) = (brand, value.pointer_mut("/realm/brand")) {
        *slot = canonical_value(&brand).map_err(|e| bad(e.message))?;
    }
    let cfg: RealmConfig = serde_json::from_value(value).map_err(|e| bad(e.to_string()))?;
    check_clients(&cfg).map_err(bad)?;
    if let Some(limits) = &cfg.realm.limits {
        limits.check("/realm/limits").map_err(|e| bad(e.message))?;
    }
    if &cfg.realm.realm_id != expect {
        return Err(bad(format!(
            "belongs to realm {} but realm {expect} was expected",
            cfg.realm.realm_id
        )));
    }
    Ok(cfg)
}

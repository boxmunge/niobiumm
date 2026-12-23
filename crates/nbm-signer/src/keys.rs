//! Key custody: realms, their issuers, and their private keys on disk.
//!
//! Layout under `<root>/var/lib/niobiumm/keys`: `realms.json` (registered
//! realms, issuers, active kid) and `<realm_id>/<kid>.key` (mode 0600, raw
//! 32-byte scalar). Private keys are held only as `SigningKey`s (zeroize on
//! drop); scalar bytes pass through `Zeroizing` buffers.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use nbm_jws::{PublicJwk, SigningKey};
use nbm_proto::SignerCode;
use nbm_types::fsutil::atomic_write;
use nbm_types::{ErrorCode, NbmError, RealmId};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::SignerError;

const REALMS_FILE: &str = "realms.json";

struct Realm {
    issuer: String,
    active: Option<String>,
    keys: BTreeMap<String, SigningKey>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Persisted {
    realms: BTreeMap<String, PersistedRealm>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRealm {
    issuer: String,
    active: Option<String>,
}

pub struct KeyStore {
    dir: PathBuf,
    realms: BTreeMap<RealmId, Realm>,
}

fn startup(message: String, fix: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, fix)
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> SignerError {
    SignerError::internal(format!("{what} {}: {e}", path.display()))
}

/// A kid is a base64url SHA-256: 43 characters. Anything else never reaches a path.
fn check_kid(kid: &str) -> Result<(), SignerError> {
    let ok = kid.len() == 43
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(SignerError::new(
            SignerCode::BadRequest,
            "a kid must be 43 characters of base64url",
        ))
    }
}

fn read_scalar(path: &Path) -> Result<SigningKey, NbmError> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| {
        startup(
            format!("cannot read key file {}: {e}", path.display()),
            "check the keys volume and its permissions",
        )
    })?);
    let scalar: Zeroizing<[u8; 32]> =
        Zeroizing::new(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
            startup(
                format!("key file {} is not a raw 32-byte scalar", path.display()),
                "restore the keys volume from backup or drop and recreate the realm's keys",
            )
        })?);
    SigningKey::from_scalar_bytes(&scalar).map_err(|e| {
        startup(
            format!(
                "key file {} is not a valid P-256 scalar: {e}",
                path.display()
            ),
            "restore the keys volume from backup",
        )
    })
}

/// `atomic_write` temp names: `.<file>.tmp.<pid>.<seq>`, here for `<kid>.key`.
fn is_atomic_temp(name: &str) -> bool {
    name.starts_with('.') && name.contains(".key.tmp.")
}

impl KeyStore {
    /// `realms.json` is written before any key directory exists, so key
    /// directories without it mean the registry was lost; deleting them as
    /// "orphans" would destroy every key.
    fn refuse_orphans_without_registry(dir: &Path) -> Result<(), NbmError> {
        let rd = fs::read_dir(dir).map_err(|e| {
            startup(
                format!("cannot list {}: {e}", dir.display()),
                "check the keys volume",
            )
        })?;
        let dirs: Vec<String> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path().display().to_string())
            .collect();
        if dirs.is_empty() {
            return Ok(());
        }
        Err(startup(
            format!(
                "{} is missing but key directories exist: {}",
                dir.join(REALMS_FILE).display(),
                dirs.join(", ")
            ),
            "restore realms.json from backup; the signer will not delete keys it cannot account for",
        ))
    }

    /// Opens (creating if absent) the key directory and loads every realm.
    pub fn open(dir: &Path) -> Result<Self, NbmError> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                startup(
                    format!("cannot create keys directory {}: {e}", dir.display()),
                    "check that the keys volume is mounted writable",
                )
            })?;
        let persisted: Persisted = match fs::read(dir.join(REALMS_FILE)) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                startup(
                    format!("{} is not valid: {e}", dir.join(REALMS_FILE).display()),
                    "restore the keys volume from backup",
                )
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Self::refuse_orphans_without_registry(dir)?;
                Persisted::default()
            }
            Err(e) => {
                return Err(startup(
                    format!("cannot read {}: {e}", dir.join(REALMS_FILE).display()),
                    "check the keys volume",
                ))
            }
        };
        let mut realms = BTreeMap::new();
        for (id, p) in persisted.realms {
            let realm_id = RealmId::parse(&id)?;
            let realm = Self::load_realm(&dir.join(&id), p)?;
            realms.insert(realm_id, realm);
        }
        let store = Self {
            dir: dir.to_path_buf(),
            realms,
        };
        store.remove_orphans()?;
        Ok(store)
    }

    fn load_realm(path: &Path, p: PersistedRealm) -> Result<Realm, NbmError> {
        let mut keys = BTreeMap::new();
        match fs::read_dir(path) {
            Ok(rd) => {
                for entry in rd {
                    let entry = entry.map_err(|e| {
                        startup(
                            format!("cannot list {}: {e}", path.display()),
                            "check the keys volume",
                        )
                    })?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if is_atomic_temp(&name) {
                        // Leftover of an interrupted key write; it holds a private scalar.
                        fs::remove_file(entry.path()).map_err(|e| {
                            startup(
                                format!("cannot remove {}: {e}", entry.path().display()),
                                "check the keys volume",
                            )
                        })?;
                        continue;
                    }
                    let kid = name.strip_suffix(".key").ok_or_else(|| {
                        startup(
                            format!(
                                "unexpected file {} in the keys volume",
                                entry.path().display()
                            ),
                            "remove it or restore the volume from backup",
                        )
                    })?;
                    let key = read_scalar(&entry.path())?;
                    if key.public_jwk().kid != kid {
                        return Err(startup(
                            format!(
                                "key file {} does not hold the key its name says",
                                entry.path().display()
                            ),
                            "restore the keys volume from backup",
                        ));
                    }
                    keys.insert(kid.to_owned(), key);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(startup(
                    format!("cannot list {}: {e}", path.display()),
                    "check the keys volume",
                ))
            }
        }
        if let Some(a) = &p.active {
            if !keys.contains_key(a) {
                return Err(startup(
                    format!(
                        "realm {} names active key {a}, but its file is missing",
                        path.display()
                    ),
                    "restore the keys volume from backup",
                ));
            }
        }
        Ok(Realm {
            issuer: p.issuer,
            active: p.active,
            keys,
        })
    }

    /// Key directories of realms that are no longer registered (a drop that
    /// was interrupted after the registry was updated) are removed.
    fn remove_orphans(&self) -> Result<(), NbmError> {
        let known: BTreeSet<String> = self.realms.keys().map(ToString::to_string).collect();
        let rd = fs::read_dir(&self.dir).map_err(|e| {
            startup(
                format!("cannot list {}: {e}", self.dir.display()),
                "check the keys volume",
            )
        })?;
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if is_dir && !known.contains(&name) {
                eprintln!("signer: removing key directory of dropped realm {name}");
                fs::remove_dir_all(entry.path()).map_err(|e| {
                    startup(
                        format!("cannot remove {}: {e}", entry.path().display()),
                        "check the keys volume",
                    )
                })?;
            }
        }
        Ok(())
    }

    /// The registry as memory holds it now.
    fn persisted(&self) -> Persisted {
        Persisted {
            realms: self
                .realms
                .iter()
                .map(|(id, r)| {
                    (
                        id.to_string(),
                        PersistedRealm {
                            issuer: r.issuer.clone(),
                            active: r.active.clone(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn write_registry(&self, p: &Persisted) -> Result<(), SignerError> {
        let bytes = serde_json::to_vec(p).map_err(|e| SignerError::internal(e.to_string()))?;
        let path = self.dir.join(REALMS_FILE);
        atomic_write(&path, &bytes, 0o600).map_err(|e| io_err("cannot write", &path, &e))
    }

    fn realm_mut(&mut self, id: &RealmId) -> Result<&mut Realm, SignerError> {
        self.realms.get_mut(id).ok_or_else(|| {
            SignerError::new(
                SignerCode::UnknownRealm,
                format!("realm {id} is not registered"),
            )
        })
    }

    /// Registers `realm` (idempotent). A different issuer replaces the old one.
    pub fn register(&mut self, id: RealmId, issuer: &str) -> Result<(), SignerError> {
        if issuer.is_empty()
            || issuer.len() > 2048
            || issuer.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(SignerError::new(
                SignerCode::BadRequest,
                "issuer must be a non-empty URL without whitespace",
            ));
        }
        // The registry is written first; memory changes only once it is on disk.
        let mut next = self.persisted();
        next.realms.insert(
            id.to_string(),
            PersistedRealm {
                issuer: issuer.to_owned(),
                active: self.realms.get(&id).and_then(|r| r.active.clone()),
            },
        );
        self.write_registry(&next)?;
        match self.realms.get_mut(&id) {
            Some(r) => r.issuer = issuer.to_owned(),
            None => {
                self.realms.insert(
                    id,
                    Realm {
                        issuer: issuer.to_owned(),
                        active: None,
                        keys: BTreeMap::new(),
                    },
                );
            }
        }
        Ok(())
    }

    /// Removes the realm and every key it has (idempotent). The registry is
    /// rewritten on every call, before memory or key files change, so a retry
    /// after a failed write leaves no stale entry naming the realm.
    pub fn drop_realm(&mut self, id: &RealmId) -> Result<(), SignerError> {
        let mut next = self.persisted();
        next.realms.remove(&id.to_string());
        self.write_registry(&next)?;
        self.realms.remove(id);
        let dir = self.dir.join(id.to_string());
        match fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err("cannot remove", &dir, &e)),
        }
    }

    /// Creates and stores a new key; it is not activated.
    pub fn generate(
        &mut self,
        id: &RealmId,
        rng: &mut impl CryptoRng,
    ) -> Result<PublicJwk, SignerError> {
        self.realm_mut(id)?;
        let mut scalar = Zeroizing::new([0u8; 32]);
        let key = loop {
            rng.fill_bytes(scalar.as_mut_slice());
            // A zero or out-of-range scalar has probability ~2^-32; draw again.
            if let Ok(k) = SigningKey::from_scalar_bytes(&scalar) {
                break k;
            }
        };
        let jwk = key.public_jwk();
        let dir = self.dir.join(id.to_string());
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| io_err("cannot create", &dir, &e))?;
        let path = dir.join(format!("{}.key", jwk.kid));
        atomic_write(&path, scalar.as_slice(), 0o600)
            .map_err(|e| io_err("cannot write", &path, &e))?;
        self.realm_mut(id)?.keys.insert(jwk.kid.clone(), key);
        Ok(jwk)
    }

    pub fn activate(&mut self, id: &RealmId, kid: &str) -> Result<(), SignerError> {
        check_kid(kid)?;
        if !self.realm_mut(id)?.keys.contains_key(kid) {
            return Err(SignerError::new(
                SignerCode::NotFound,
                format!("realm {id} has no key {kid}"),
            ));
        }
        let mut next = self.persisted();
        if let Some(r) = next.realms.get_mut(&id.to_string()) {
            r.active = Some(kid.to_owned());
        }
        self.write_registry(&next)?;
        self.realm_mut(id)?.active = Some(kid.to_owned());
        Ok(())
    }

    /// Deletes the named keys; refuses (deleting nothing) if one is active.
    pub fn delete(&mut self, id: &RealmId, kids: &[String]) -> Result<(), SignerError> {
        kids.iter().try_for_each(|k| check_kid(k))?;
        let realm = self.realm_mut(id)?;
        if let Some(a) = realm.active.as_ref().filter(|a| kids.contains(a)) {
            return Err(SignerError::new(
                SignerCode::ActiveKey,
                format!("key {a} is the active key of realm {id}"),
            ));
        }
        self.remove_keys(id, kids.to_vec())
    }

    /// Deletes every key of the realm not listed; refuses if that would delete the active key.
    pub fn keep_only(&mut self, id: &RealmId, kids: &[String]) -> Result<(), SignerError> {
        kids.iter().try_for_each(|k| check_kid(k))?;
        let realm = self.realm_mut(id)?;
        if let Some(a) = realm.active.as_ref().filter(|a| !kids.contains(a)) {
            return Err(SignerError::new(
                SignerCode::ActiveKey,
                format!("key {a} is the active key of realm {id} and is not in the keep list"),
            ));
        }
        let doomed = realm
            .keys
            .keys()
            .filter(|k| !kids.contains(k))
            .cloned()
            .collect();
        self.remove_keys(id, doomed)
    }

    fn remove_keys(&mut self, id: &RealmId, kids: Vec<String>) -> Result<(), SignerError> {
        let dir = self.dir.join(id.to_string());
        for kid in kids {
            let path = dir.join(format!("{kid}.key"));
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_err("cannot remove", &path, &e)),
            }
            self.realm_mut(id)?.keys.remove(&kid);
        }
        Ok(())
    }

    /// `(public jwk, active)` for every key of the realm, by kid.
    pub fn list(&self, id: &RealmId) -> Result<Vec<(PublicJwk, bool)>, SignerError> {
        let realm = self.realms.get(id).ok_or_else(|| {
            SignerError::new(
                SignerCode::UnknownRealm,
                format!("realm {id} is not registered"),
            )
        })?;
        Ok(realm
            .keys
            .iter()
            .map(|(kid, k)| (k.public_jwk(), realm.active.as_ref() == Some(kid)))
            .collect())
    }

    /// The realm's issuer and active key.
    pub fn signing(&self, id: &RealmId) -> Result<(&str, &SigningKey), SignerError> {
        let realm = self.realms.get(id).ok_or_else(|| {
            SignerError::new(
                SignerCode::UnknownRealm,
                format!("realm {id} is not registered"),
            )
        })?;
        let key = realm
            .active
            .as_ref()
            .and_then(|a| realm.keys.get(a))
            .ok_or_else(|| {
                SignerError::new(
                    SignerCode::NoActiveKey,
                    format!("realm {id} has no active key"),
                )
            })?;
        Ok((&realm.issuer, key))
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;

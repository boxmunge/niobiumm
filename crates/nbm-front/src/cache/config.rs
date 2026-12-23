//! Per-realm configuration cache: stat on every call, reload when the file's stamp changes.
//! A file that fails to load is unavailable for as long as its stamp stands; there is no
//! last-good copy to serve from. A load that failed because reading failed is not recorded:
//! the next call loads again. Only the gate hosts of the last good load are kept, for
//! [`ConfigCache::last_good_gate_hosts`].
use super::Unavailable;
use crate::log::{Level, Line, Logger};
use crate::stamp::{stamp, FileStamp};
use nbm_store::{read_config, RealmConfig};
use nbm_types::paths::Paths;
use nbm_types::{ErrorCode, Host, RealmId};
use std::collections::HashMap;
use std::io;
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::Barrier;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[derive(Default)]
enum State {
    #[default]
    Empty,
    Good(FileStamp, Arc<RealmConfig>),
    Bad(FileStamp),
    /// The file could not be stamped (for example a symlink); logged once per error kind.
    StatErr(io::ErrorKind),
}

#[cfg(any(test, feature = "test-hooks"))]
type Hook = (RealmId, Arc<Barrier>, Arc<Barrier>);

type Slot = Arc<Mutex<State>>;

/// One slot per realm: a reload holds only that realm's slot, never the map.
pub struct ConfigCache {
    paths: Paths,
    logger: Logger,
    slots: Mutex<HashMap<RealmId, Slot>>,
    /// The gate hosts of each realm's last good load in this process.
    last_hosts: Mutex<HashMap<RealmId, Arc<[Host]>>>,
    #[cfg(any(test, feature = "test-hooks"))]
    hook: Mutex<Option<Hook>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ConfigCache {
    #[must_use]
    pub fn new(paths: Paths, logger: Logger) -> Self {
        Self {
            paths,
            logger,
            slots: Mutex::new(HashMap::new()),
            last_hosts: Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-hooks"))]
            hook: Mutex::new(None),
        }
    }

    fn log(&self, msg: String) {
        self.logger
            .emit(Line::new(Level::Error, "config_invalid", msg));
    }

    /// The realm's configuration, `Ok(None)` when it has no file. Callers pass only realm ids
    /// the registry lists: a slot is kept for every id whose file exists.
    ///
    /// # Errors
    /// `ConfigInvalid` when the file cannot be stamped, does not parse or names another realm.
    pub fn get(&self, id: &RealmId) -> Result<Option<Arc<RealmConfig>>, Unavailable> {
        let path = self.paths.config(id);
        let now = stamp(&path);
        let now = match now {
            Ok(None) => {
                lock(&self.slots).remove(id);
                lock(&self.last_hosts).remove(id);
                return Ok(None);
            }
            other => other,
        };
        let slot = Arc::clone(lock(&self.slots).entry(*id).or_default());
        let mut state = lock(&slot);
        let now = match now {
            Ok(Some(s)) => s,
            Ok(None) => return Ok(None),
            Err(e) => {
                if !matches!(*state, State::StatErr(k) if k == e.kind()) {
                    self.log(format!("{}: {e}", path.display()));
                    *state = State::StatErr(e.kind());
                }
                return Err(Unavailable::ConfigInvalid);
            }
        };
        match &*state {
            State::Good(s, c) if *s == now => return Ok(Some(Arc::clone(c))),
            State::Bad(s) if *s == now => return Err(Unavailable::ConfigInvalid),
            _ => {}
        }
        // The stamp above may predate a reload another caller finished while we waited for the
        // slot; stamp again so the load is recorded against what is on disk now.
        let now = match stamp(&path) {
            Ok(Some(s)) => s,
            Ok(None) => {
                *state = State::Empty;
                return Ok(None);
            }
            Err(e) => {
                *state = State::StatErr(e.kind());
                self.log(format!("{}: {e}", path.display()));
                return Err(Unavailable::ConfigInvalid);
            }
        };
        match &*state {
            State::Good(s, c) if *s == now => return Ok(Some(Arc::clone(c))),
            State::Bad(s) if *s == now => return Err(Unavailable::ConfigInvalid),
            _ => {}
        }
        #[cfg(any(test, feature = "test-hooks"))]
        self.pause(id);
        match read_config(&path, id) {
            Ok(cfg) => {
                let cfg = Arc::new(cfg);
                *state = State::Good(now, Arc::clone(&cfg));
                let hosts = cfg.gate_routes.iter().map(|r| r.host.clone()).collect();
                lock(&self.last_hosts).insert(*id, hosts);
                Ok(Some(cfg))
            }
            // Reading failed (out of descriptors, an I/O error): nothing is learned about
            // the file, so nothing is recorded and the next call loads again.
            Err(e) if e.code == ErrorCode::Internal => {
                self.logger.emit_coalesced(
                    &format!("config_read_failed {id}"),
                    Line::new(
                        Level::Error,
                        "config_read_failed",
                        format!("{} ({}): {}", e.message, e.code.as_str(), e.fix),
                    ),
                );
                Err(Unavailable::ConfigInvalid)
            }
            Err(e) => {
                self.log(format!("{} ({}): {}", e.message, e.code.as_str(), e.fix));
                *state = State::Bad(now);
                Err(Unavailable::ConfigInvalid)
            }
        }
    }

    /// The gate hosts of the realm's last configuration that loaded in this process, or `None`
    /// when none has (or its file has since gone). For deciding what a configuration that
    /// cannot be used now may claim; never for serving the realm.
    #[must_use]
    pub fn last_good_gate_hosts(&self, id: &RealmId) -> Option<Arc<[Host]>> {
        lock(&self.last_hosts).get(id).cloned()
    }

    /// Test hook: the next load of `id` waits on `entered`, then on `release`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn pause_load_of(&self, id: RealmId, entered: Arc<Barrier>, release: Arc<Barrier>) {
        *lock(&self.hook) = Some((id, entered, release));
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn pause(&self, id: &RealmId) {
        let hook = lock(&self.hook).take_if(|h| &h.0 == id);
        if let Some((_, entered, release)) = hook {
            entered.wait();
            release.wait();
        }
    }
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;

//! The registry cache: stat `config/registry.json` on every call and reload when its stamp
//! changes. When the file is missing the registry is built read-only in memory from the
//! configuration files, and rebuilt when the configuration directory changes. Front never
//! writes the registry. A load that failed because reading failed is not kept: the next call
//! loads again, and until one succeeds the last registry loaded is served, so one unreadable
//! file does not stop every realm.
use super::Unavailable;
use crate::log::{Level, Line, Logger};
use crate::stamp::{stamp, FileStamp};
use nbm_store::{read_config, read_registry, RealmConfig, Registry};
use nbm_types::paths::Paths;
use nbm_types::{ErrorCode, RealmId};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

/// What the cached value was derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// `registry.json` with this stamp.
    File(FileStamp),
    /// The configuration directory: its stamp and every `rlm_*.json` name with its stamp. A
    /// change is missed only if a file is edited in place, keeping its size, within one
    /// timestamp tick of the previous load; configuration files are replaced by rename, which
    /// changes the inode.
    Built {
        dir: Option<FileStamp>,
        files: Vec<(String, FileStamp)>,
    },
    /// Stamping or listing `path` failed; logged once per (path, error kind).
    StatErr(io::ErrorKind, String),
}

struct Loaded {
    value: Result<Registry, String>,
    /// Configuration files skipped while building.
    skipped: Vec<String>,
    /// A file could not be read (out of descriptors, an I/O error): the result says nothing
    /// about the files, so it is not kept and the next call loads again.
    transient: bool,
}

#[derive(Default)]
struct Slot {
    generation: u64,
    entry: Option<Entry>,
}

struct Entry {
    source: Source,
    value: Option<Arc<Registry>>,
}

pub struct RegistryCache {
    paths: Paths,
    logger: Logger,
    entry: Mutex<Slot>,
}

fn rlm_stem(name: &str) -> Option<&str> {
    name.strip_prefix("rlm_")?;
    name.strip_suffix(".json")
}

impl RegistryCache {
    #[must_use]
    pub fn new(paths: Paths, logger: Logger) -> Self {
        Self {
            paths,
            logger,
            entry: Mutex::new(Slot::default()),
        }
    }

    fn log(&self, event: &'static str, msg: String) {
        self.logger.emit(Line::new(Level::Error, event, msg));
    }

    /// Stats the registry file, or lists the configuration directory when it is absent. No lock.
    fn source(&self) -> (Source, Option<String>) {
        let dir = self.paths.config_dir();
        let file = dir.join("registry.json");
        let err = |e: &io::Error, p: &std::path::Path| {
            (
                Source::StatErr(e.kind(), p.display().to_string()),
                Some(format!("{}: {e}", p.display())),
            )
        };
        match stamp(&file) {
            Ok(Some(s)) => return (Source::File(s), None),
            Ok(None) => {}
            Err(e) => return err(&e, &file),
        }
        let dir_stamp = match stamp(&dir) {
            Ok(d) => d,
            Err(e) => return err(&e, &dir),
        };
        let mut files = Vec::new();
        if dir_stamp.is_some() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) => return err(&e, &dir),
            };
            for item in rd {
                let item = match item {
                    Ok(i) => i,
                    Err(e) => return err(&e, &dir),
                };
                let name = item.file_name().to_string_lossy().into_owned();
                if rlm_stem(&name).is_some() {
                    match stamp(&item.path()) {
                        Ok(Some(st)) => files.push((name, st)),
                        // Removed since the listing; the next call sees the new directory.
                        Ok(None) => {}
                        Err(e) => return err(&e, &item.path()),
                    }
                }
            }
            files.sort_by(|a, b| a.0.cmp(&b.0));
        }
        (
            Source::Built {
                dir: dir_stamp,
                files,
            },
            None,
        )
    }

    fn load(&self, source: &Source, stat_err: Option<String>) -> Loaded {
        match source {
            Source::File(_) => {
                let read = read_registry(&self.paths.config_dir());
                let transient = matches!(&read, Err(e) if e.code == ErrorCode::Internal);
                Loaded {
                    value: read
                        .map_err(|e| format!("{} ({}): {}", e.message, e.code.as_str(), e.fix)),
                    skipped: Vec::new(),
                    transient,
                }
            }
            // Stamped again on every call, so the entry is replaced as soon as the error goes.
            Source::StatErr(..) => Loaded {
                value: Err(stat_err.unwrap_or_default()),
                skipped: Vec::new(),
                transient: false,
            },
            Source::Built { files, .. } => {
                let dir = self.paths.config_dir();
                let mut configs: Vec<RealmConfig> = Vec::new();
                let mut skipped = Vec::new();
                let mut transient = false;
                for (name, _) in files {
                    let path = dir.join(name);
                    let read = rlm_stem(name)
                        .map(RealmId::parse)
                        .transpose()
                        .map_err(|e| e.message)
                        .and_then(|id| {
                            id.ok_or_else(|| "bad name".to_owned()).and_then(|id| {
                                read_config(&path, &id).map_err(|e| {
                                    transient |= e.code == ErrorCode::Internal;
                                    e.message
                                })
                            })
                        });
                    match read {
                        Ok(c) => configs.push(c),
                        Err(why) => {
                            skipped.push(format!("skipped while building the registry: {why}"));
                        }
                    }
                }
                Loaded {
                    value: Registry::build(&configs, &[]).map_err(|e| e.message),
                    skipped,
                    transient,
                }
            }
        }
    }

    /// The current registry.
    ///
    /// # Errors
    /// `RegistryInvalid` when the file does not parse, or the configuration files conflict or
    /// cannot be listed (no previous copy is served); or when a file cannot be read and no
    /// registry was loaded before.
    pub fn get(&self) -> Result<Arc<Registry>, Unavailable> {
        loop {
            let (source, stat_err) = self.source();
            let seen = {
                let slot = self.entry.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(e) = slot.entry.as_ref().filter(|e| e.source == source) {
                    return e.value.clone().ok_or(Unavailable::RegistryInvalid);
                }
                slot.generation
            };
            let loaded = self.load(&source, stat_err);
            let mut slot = self.entry.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.generation != seen {
                // Another caller stored while we loaded: discard ours and look again.
                continue;
            }
            if loaded.transient {
                let why = loaded.skipped.join("; ");
                let why = loaded.value.err().unwrap_or(why);
                self.logger.emit_coalesced(
                    "registry_read_failed",
                    Line::new(Level::Error, "registry_read_failed", why),
                );
                return slot
                    .entry
                    .as_ref()
                    .and_then(|e| e.value.clone())
                    .ok_or(Unavailable::RegistryInvalid);
            }
            for msg in loaded.skipped {
                self.log("config_invalid", msg);
            }
            let value = match loaded.value {
                Ok(r) => Some(Arc::new(r)),
                Err(msg) => {
                    self.log("registry_invalid", msg);
                    None
                }
            };
            slot.generation = slot.generation.wrapping_add(1);
            slot.entry = Some(Entry {
                source,
                value: value.clone(),
            });
            return value.ok_or(Unavailable::RegistryInvalid);
        }
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;

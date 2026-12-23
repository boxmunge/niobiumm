//! Signatures the audit has released but not yet written as a line (spec §2.4): the repeats
//! of open windows and the counts not yet written, per `(realm, kind, kid, caller)`. They are
//! kept in a small file beside the audit, so a signer that stops without writing its lines (a
//! kill, say) finds them when it starts again. The file is rewritten before a signature is
//! released when that signature's key isn't in the file yet, or when counts left it (they are
//! in a line now); a further signature of a key already in the file is written at most
//! [`WRITE_GAP`] later, by the next signature or the server's timer. So a kill loses at most
//! the last [`WRITE_GAP`] of repeats of keys the file already names, never a key. Writes go
//! through a rename and are flushed to disk on every sweep.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nbm_types::canonical_json;
use serde::{Deserialize, Serialize};

use crate::audit_counts::CountKey;

/// One key's signatures not yet in a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    pub count: u64,
    /// The earliest of them (or earlier).
    pub first_at: i64,
    pub last_at: i64,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    realm_id: String,
    kind: String,
    kid: String,
    caller_uid: u32,
    #[serde(flatten)]
    held: Held,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OnDisk {
    held: Vec<Entry>,
}

fn kind_of(s: &str) -> Option<&'static str> {
    match s {
        "id_token" => Some("id_token"),
        "access_token" => Some("access_token"),
        _ => None,
    }
}

/// The longest a further signature of a key already in the file waits to be written.
pub const WRITE_GAP: Duration = Duration::from_millis(250);
/// How often the server's timer looks for a deferred write: twice a gap, so none waits longer than one.
pub const WRITE_TICK: Duration = Duration::from_millis(125);

pub struct HeldFile {
    path: PathBuf,
    tmp: PathBuf,
    held: BTreeMap<CountKey, Held>,
    /// Changed since the last write.
    dirty: bool,
    /// Changed in a way the next save must write at once: a key the file lacks, or counts
    /// that are in a line now.
    urgent: bool,
    /// The keys the file held when last written.
    on_disk: BTreeSet<CountKey>,
    written_at: Option<Instant>,
    /// [`WRITE_GAP`]; tests set it.
    pub(crate) gap: Duration,
    /// Written since the last flush to disk.
    unsynced: bool,
}

/// What [`HeldFile::open`] found from the signer's previous run.
pub enum Found {
    Nothing,
    Held(Vec<(CountKey, Held)>),
    /// The file could not be read; it was moved to the path given.
    Unreadable {
        moved_to: PathBuf,
        reason: String,
    },
}

fn parse(bytes: &[u8]) -> Result<Vec<(CountKey, Held)>, String> {
    let d: OnDisk = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    d.held
        .into_iter()
        .map(|e| {
            let kind = kind_of(&e.kind).ok_or_else(|| format!("unknown kind {:?}", e.kind))?;
            Ok((
                CountKey {
                    realm_id: e.realm_id,
                    kind,
                    kid: e.kid,
                    caller_uid: e.caller_uid,
                },
                e.held,
            ))
        })
        .collect()
}

impl HeldFile {
    /// Opens the file at `path`, handing back what the previous run left in it. The caller
    /// takes those over (with [`HeldFile::add`]) and they stay in the file until written.
    ///
    /// # Errors
    /// The file exists but can't be read or moved aside.
    pub fn open(path: PathBuf) -> io::Result<(Self, Found)> {
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        let f = Self {
            tmp: PathBuf::from(tmp),
            path,
            held: BTreeMap::new(),
            dirty: false,
            urgent: false,
            on_disk: BTreeSet::new(),
            written_at: None,
            gap: WRITE_GAP,
            unsynced: false,
        };
        let found = match fs::read(&f.path) {
            Ok(bytes) => match parse(&bytes) {
                Ok(v) if v.is_empty() => Found::Nothing,
                Ok(v) => Found::Held(v),
                Err(reason) => {
                    let mut aside = f.path.clone().into_os_string();
                    aside.push(".unreadable");
                    let aside = PathBuf::from(aside);
                    fs::rename(&f.path, &aside)?;
                    Found::Unreadable {
                        moved_to: aside,
                        reason,
                    }
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Found::Nothing,
            Err(e) => return Err(e),
        };
        Ok((f, found))
    }

    pub fn add(&mut self, key: &CountKey, at: i64, n: u64) {
        if n == 0 {
            return;
        }
        let h = self.held.entry(key.clone()).or_insert(Held {
            count: 0,
            first_at: at,
            last_at: at,
        });
        h.count = h.count.saturating_add(n);
        h.first_at = h.first_at.min(at);
        h.last_at = h.last_at.max(at);
        self.dirty = true;
        self.urgent |= !self.on_disk.contains(key);
    }

    /// Takes over what a previous run left.
    pub fn restore(&mut self, key: &CountKey, h: Held) {
        self.held.insert(key.clone(), h);
        self.dirty = true;
        self.urgent = true;
    }

    /// `n` of `key`'s signatures are now in a line.
    pub fn remove(&mut self, key: &CountKey, n: u64) {
        if n == 0 {
            return;
        }
        if let Some(h) = self.held.get_mut(key) {
            h.count = h.count.saturating_sub(n);
            if h.count == 0 {
                self.held.remove(key);
            }
            self.dirty = true;
            self.urgent = true;
        }
    }

    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.held.values().map(|h| h.count).sum()
    }

    /// Writes the file if anything changed; with `sync`, flushes it to disk as well. Without
    /// `sync`, further signatures of keys already in the file wait until [`WRITE_GAP`] has
    /// passed since the last write (see the module doc).
    ///
    /// # Errors
    /// Any I/O error; the change is then written by the next save.
    pub fn save(&mut self, sync: bool) -> io::Result<()> {
        if !self.dirty && !(sync && self.unsynced) {
            return Ok(());
        }
        let recent = self.written_at.is_some_and(|t| t.elapsed() < self.gap);
        if !sync && !self.urgent && recent {
            return Ok(());
        }
        let d = OnDisk {
            held: self
                .held
                .iter()
                .map(|(k, h)| Entry {
                    realm_id: k.realm_id.clone(),
                    kind: k.kind.to_owned(),
                    kid: k.kid.clone(),
                    caller_uid: k.caller_uid,
                    held: *h,
                })
                .collect(),
        };
        let v = serde_json::to_value(&d).map_err(io::Error::other)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.tmp)?;
        f.write_all(&canonical_json(&v))?;
        if sync {
            f.sync_data()?;
        }
        drop(f);
        fs::rename(&self.tmp, &self.path)?;
        self.dirty = false;
        self.urgent = false;
        self.on_disk = self.held.keys().cloned().collect();
        self.written_at = Some(Instant::now());
        self.unsynced = true;
        if sync {
            File::open(self.path.parent().unwrap_or(Path::new(".")))?.sync_all()?;
            self.unsynced = false;
        }
        Ok(())
    }
}

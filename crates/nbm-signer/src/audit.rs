//! Append-only signature audit (spec §2.4): one canonical-JSON line per signature, except
//! that repeats of the same `(realm, kind, sub, aud, kid, caller)` within
//! [`REPEAT_WINDOW_SECS`] of its first line are counted and written as one summary line when
//! the window closes. Steady refreshing by one app therefore costs a few lines per window, not
//! one per token.
//!
//! Signing never stops because the audit is full. When the per-signature share of the budget
//! ([`Share::Detail`]) is used up by records inside the retention window, signatures are
//! counted per `(realm, kind, kid, caller)` instead ([`crate::audit_counts`]): the first of
//! each count window is still written in full, and one count line closes it, both in the
//! reserved share. Counts are written at least every [`CHECKPOINT_SECS`], so only that much
//! is held in memory. Every signature is still counted; only its `sub`, `aud` and `jti` may
//! be missing. Should the reserved share fill too, counts are held in memory and written once
//! there is room. Open windows are written out when the signer stops.
//!
//! A write error leaves the windows as they were, so a signature already released is never
//! left without a line or a count.
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use nbm_types::canonical_json;
use serde_json::{json, Value};

#[cfg(doc)]
use crate::audit_counts::CHECKPOINT_SECS;
use crate::audit_counts::{CountKey, Counts};
use crate::audit_files::{AuditError, Files, Policy, Share};
use crate::audit_held::{Found, HeldFile};

/// How long after a key's full line further signatures of that key are only counted.
pub const REPEAT_WINDOW_SECS: i64 = 600;
/// Most keys counted at once; a key beyond this is written in full every time. The table
/// is sized for this once, so it never grows under load (see the memory test).
pub(crate) const MAX_WINDOWS: usize = 8_192;
/// How often closed windows are swept out and their summaries written.
pub const SWEEP_EVERY_SECS: i64 = 60;

/// One signature, as the audit records it.
pub struct Signature {
    pub realm_id: String,
    pub kind: &'static str,
    pub sub: String,
    pub aud: String,
    pub kid: String,
    pub caller_uid: u32,
    pub jti: Option<String>,
}

/// A window's key. The strings are boxed (no spare capacity) to keep a full table small.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    realm_id: Box<str>,
    kind: &'static str,
    sub: Box<str>,
    aud: Box<str>,
    kid: Box<str>,
    caller_uid: u32,
}

struct Window {
    first_at: i64,
    last_at: i64,
    repeats: u64,
}

impl Key {
    fn of(s: &Signature) -> Self {
        Self {
            realm_id: s.realm_id.as_str().into(),
            kind: s.kind,
            sub: s.sub.as_str().into(),
            aud: s.aud.as_str().into(),
            kid: s.kid.as_str().into(),
            caller_uid: s.caller_uid,
        }
    }

    fn count_key(&self) -> CountKey {
        CountKey {
            realm_id: self.realm_id.to_string(),
            kind: self.kind,
            kid: self.kid.to_string(),
            caller_uid: self.caller_uid,
        }
    }

    fn fields(&self, at: i64) -> Value {
        json!({"at": at, "realm_id": self.realm_id, "kind": self.kind, "sub": self.sub,
               "aud": self.aud, "kid": self.kid, "caller_uid": self.caller_uid})
    }
}

fn line(v: &Value) -> Vec<u8> {
    let mut bytes = canonical_json(v);
    bytes.push(b'\n');
    bytes
}

/// The summary of a closed window: `repeats` further signatures from `window_start` to `at`.
fn summary(key: &Key, w: &Window) -> Value {
    let mut v = key.fields(w.last_at);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("repeats".into(), json!(w.repeats));
        obj.insert("window_start".into(), json!(w.first_at));
    }
    v
}

pub struct AuditLog {
    files: Files,
    windows: HashMap<Key, Window>,
    counts: Counts,
    /// Signatures released and not yet in a line, kept on disk too.
    held: HeldFile,
    /// When per-signature detail last stopped, while it is stopped.
    counting_since: Option<i64>,
    last_sweep: i64,
}

/// `e` with the file it concerns in its message, so a start-up failure names it.
fn naming(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Where the signatures not yet in a line are kept, beside the audit at `path`.
fn held_path(path: &Path) -> PathBuf {
    path.with_extension("held.json")
}

impl AuditLog {
    /// Opens the audit at `path`. Signatures that a previous run released but did not write
    /// as lines are taken over and written as count lines, after an `audit.counts_restored`
    /// note.
    ///
    /// # Errors
    /// The held file can't be read, or the note can't be written.
    pub fn open(path: PathBuf, policy: Policy, now: i64) -> io::Result<Self> {
        let held_at = held_path(&path);
        let (held, found) = HeldFile::open(held_at.clone()).map_err(|e| naming(&held_at, &e))?;
        let audit_at = path.clone();
        let mut log = Self {
            files: Files::new(path, policy),
            windows: HashMap::with_capacity(MAX_WINDOWS),
            counts: Counts::default(),
            held,
            counting_since: None,
            last_sweep: i64::MIN,
        };
        match found {
            Found::Nothing => {}
            Found::Held(v) => {
                let total: u64 = v.iter().map(|(_, h)| h.count).sum();
                for (ck, h) in v {
                    log.held.restore(&ck, h);
                    log.counts.restore(ck, h, now);
                }
                eprintln!(
                    "signer: audit: {total} signatures from before this start are not yet in a \
                     line; writing them as counts"
                );
                let note =
                    json!({"at": now, "event": "audit.counts_restored", "signatures": total});
                log.note(now, &note).map_err(|e| naming(&audit_at, &e))?;
            }
            Found::Unreadable { moved_to, reason } => {
                eprintln!(
                    "signer: audit: the held counts could not be read ({reason}); moved to {}",
                    moved_to.display()
                );
                let note = json!({"at": now, "event": "audit.held_unreadable",
                                  "moved_to": moved_to.display().to_string()});
                log.note(now, &note).map_err(|e| naming(&audit_at, &e))?;
            }
        }
        log.held.save(true).map_err(|e| naming(&held_at, &e))?;
        Ok(log)
    }

    /// Whether, at `now`, signatures are counted rather than written one by one.
    pub fn counts_only(&self, now: i64) -> bool {
        self.files.refusing(Share::Detail, now)
    }

    /// Records one signature made at `now`. An error means the signature must not be released.
    /// A signature that is not written as a line is in the held file before this returns,
    /// unless its key is already there; then it is written within
    /// [`crate::audit_held::WRITE_GAP`].
    ///
    /// # Errors
    /// A write failure. A full budget is never an error.
    pub fn record(&mut self, now: i64, sig: &Signature) -> io::Result<()> {
        self.record_lines(now, sig)?;
        self.held.save(false)
    }

    fn record_lines(&mut self, now: i64, sig: &Signature) -> io::Result<()> {
        self.sweep(now)?;
        let key = Key::of(sig);
        if let Some(w) = self.windows.get_mut(&key) {
            if now < w.first_at.saturating_add(REPEAT_WINDOW_SECS) {
                w.repeats = w.repeats.saturating_add(1);
                w.last_at = w.last_at.max(now);
                self.held.add(&key.count_key(), now, 1);
                return Ok(());
            }
        }
        if let Some(w) = self.windows.remove(&key) {
            self.close(key.clone(), w, now)?;
        }
        let mut v = key.fields(now);
        if let (Some(jti), Some(obj)) = (&sig.jti, v.as_object_mut()) {
            obj.insert("jti".into(), Value::String(jti.clone()));
        }
        if !self.detail(now, &v)? {
            let ck = key.count_key();
            // The first of a count window is written in full when the reserved share has room.
            let sampled = !self.counts.is_open(&ck) && self.reserved(now, &v)?;
            let n = u64::from(!sampled);
            self.held.add(&ck, now, n);
            self.counts.add(ck, now, n);
            return Ok(());
        }
        if self.windows.len() < MAX_WINDOWS {
            let w = Window {
                first_at: now,
                last_at: now,
                repeats: 0,
            };
            self.windows.insert(key, w);
        }
        Ok(())
    }
    /// Writes `v` to the detail share: `false` when that share is full. An error means `v`
    /// was not written.
    fn detail(&mut self, now: i64, v: &Value) -> io::Result<bool> {
        match self.files.append(now, Share::Detail, &line(v)) {
            Ok(()) => {
                if let Some(since) = self.counting_since {
                    let note = json!({"at": now, "event": "audit.detail_resumed",
                                      "counting_since": since});
                    // `v` is written; a note that fails is tried again with the next line.
                    match self.note(now, &note) {
                        Ok(()) => self.counting_since = None,
                        Err(e) => {
                            eprintln!("signer: audit: this note could not be written ({e}): {note}")
                        }
                    }
                }
                Ok(true)
            }
            Err(AuditError::Full { until }) => {
                if self.counting_since.is_none() {
                    let note = json!({"at": now, "event": "audit.counting_only",
                                      "detail_resumes_at": until});
                    self.note(now, &note)?;
                    self.counting_since = Some(now);
                }
                Ok(false)
            }
            Err(AuditError::Io(e)) => Err(e),
        }
    }

    /// Writes `v` to the reserved share: `false` when it is full.
    fn reserved(&mut self, now: i64, v: &Value) -> io::Result<bool> {
        match self.files.append(now, Share::Reserved, &line(v)) {
            Ok(()) => Ok(true),
            Err(AuditError::Full { .. }) => Ok(false),
            Err(AuditError::Io(e)) => Err(e),
        }
    }

    /// The audit's own note: in the reserved share, or in the log when even that is full.
    fn note(&mut self, now: i64, v: &Value) -> io::Result<()> {
        if !self.reserved(now, v)? {
            eprintln!("signer: audit: no room for this note: {v}");
        }
        Ok(())
    }

    /// Writes the summary of a window taken out of the table, if it counted anything. With
    /// detail paused, its repeats join the count window instead. On an error the window is
    /// put back as it was.
    fn close(&mut self, key: Key, w: Window, now: i64) -> io::Result<()> {
        if w.repeats == 0 {
            return Ok(());
        }
        match self.detail(now, &summary(&key, &w)) {
            Ok(true) => {
                self.held.remove(&key.count_key(), w.repeats);
                Ok(())
            }
            Ok(false) => {
                self.counts.add(key.count_key(), now, w.repeats);
                Ok(())
            }
            Err(e) => {
                self.windows.insert(key, w);
                Err(e)
            }
        }
    }

    /// Writes the count line of every window that is due at `now` (every window with counts,
    /// when `all`) and forgets the windows that are over. A window whose line finds no room
    /// keeps counting; those are returned.
    fn write_counts(&mut self, now: i64, all: bool) -> io::Result<Vec<CountKey>> {
        let due_at = (!all).then_some(now);
        let mut held = Vec::new();
        for ck in self.counts.due(due_at) {
            if let Some(v) = self.counts.line(&ck) {
                if self.reserved(now, &v)? {
                    let n = self.counts.written(&ck);
                    self.held.remove(&ck, n);
                } else {
                    held.push(ck);
                }
            }
        }
        self.counts.drop_ended(due_at);
        Ok(held)
    }

    /// At most once a minute, closes every window that has ended, writes the counts that are
    /// due and flushes the held file to disk. The server also calls this on a timer, so
    /// nothing waits on the next signature.
    ///
    /// # Errors
    /// A write failure; every window is then kept as it was.
    pub fn sweep(&mut self, now: i64) -> io::Result<()> {
        if now < self.last_sweep.saturating_add(SWEEP_EVERY_SECS) {
            return Ok(());
        }
        let ended: Vec<(Key, Window)> = self
            .windows
            .extract_if(|_, w| now >= w.first_at.saturating_add(REPEAT_WINDOW_SECS))
            .collect();
        let mut ended = ended.into_iter();
        while let Some((key, w)) = ended.next() {
            if let Err(e) = self.close(key, w, now) {
                self.windows.extend(ended);
                return Err(e);
            }
        }
        let held = self.write_counts(now, false)?;
        if !held.is_empty() {
            eprintln!(
                "signer: audit: {} count windows are held until the audit has room",
                held.len()
            );
        }
        self.held.save(true)?;
        self.last_sweep = now;
        Ok(())
    }

    /// Writes the held file if a change to it is due (see [`crate::audit_held`]). The server
    /// calls this every [`crate::audit_held::WRITE_GAP`], so a deferred change waits no
    /// longer than that when no further signature arrives.
    ///
    /// # Errors
    /// A write failure; the change is written by the next save.
    pub fn save_held(&mut self) -> io::Result<()> {
        self.held.save(false)
    }

    /// Writes out every open window, for a signer that is stopping. A count that can't be
    /// written stays in the held file, and the next start writes it.
    pub fn flush(&mut self, now: i64) {
        let open: Vec<(Key, Window)> = self.windows.drain().collect();
        for (key, w) in open {
            if let Err(e) = self.close(key, w, now) {
                eprintln!("signer: audit: a summary could not be written ({e}); it is kept");
            }
        }
        match self.write_counts(now, true) {
            Ok(held) if held.is_empty() => {}
            Ok(held) => eprintln!(
                "signer: audit: no room for {} count lines; they are kept for the next start",
                held.len()
            ),
            Err(e) => eprintln!("signer: audit: counts could not be written ({e}); they are kept"),
        }
        if let Err(e) = self.held.save(true) {
            eprintln!("signer: audit: the held counts could not be saved: {e}");
        }
    }
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;

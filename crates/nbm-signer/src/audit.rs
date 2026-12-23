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
//! reserved share. Every signature is still counted; only its `sub`, `aud` and `jti` may be
//! missing. Should the reserved share fill too, counts are held in memory and written once
//! there is room. Open windows are written out when the signer stops.
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

use nbm_types::canonical_json;
use serde_json::{json, Value};

use crate::audit_counts::{CountKey, Counts};
use crate::audit_files::{AuditError, Files, Policy, Share};

/// How long after a key's full line further signatures of that key are only counted.
pub const REPEAT_WINDOW_SECS: i64 = 600;
/// Most keys counted at once; a key beyond this is written in full every time.
const MAX_WINDOWS: usize = 65_536;
/// How often closed windows are swept out and their summaries written.
const SWEEP_EVERY_SECS: i64 = 60;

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

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    realm_id: String,
    kind: &'static str,
    sub: String,
    aud: String,
    kid: String,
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
            realm_id: s.realm_id.clone(),
            kind: s.kind,
            sub: s.sub.clone(),
            aud: s.aud.clone(),
            kid: s.kid.clone(),
            caller_uid: s.caller_uid,
        }
    }

    fn count_key(&self) -> CountKey {
        CountKey {
            realm_id: self.realm_id.clone(),
            kind: self.kind,
            kid: self.kid.clone(),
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
    /// When per-signature detail last stopped, while it is stopped.
    counting_since: Option<i64>,
    last_sweep: i64,
}

impl AuditLog {
    pub fn new(path: PathBuf, policy: Policy) -> Self {
        Self {
            files: Files::new(path, policy),
            windows: HashMap::new(),
            counts: Counts::default(),
            counting_since: None,
            last_sweep: i64::MIN,
        }
    }

    /// Whether, at `now`, signatures are counted rather than written one by one.
    pub fn counts_only(&self, now: i64) -> bool {
        self.files.refusing(Share::Detail, now)
    }

    /// Records one signature made at `now`. An error means the signature must not be released.
    ///
    /// # Errors
    /// A write failure. A full budget is never an error.
    pub fn record(&mut self, now: i64, sig: &Signature) -> io::Result<()> {
        self.sweep(now)?;
        let key = Key::of(sig);
        if let Some(w) = self.windows.get_mut(&key) {
            if now < w.first_at.saturating_add(REPEAT_WINDOW_SECS) {
                w.repeats = w.repeats.saturating_add(1);
                w.last_at = w.last_at.max(now);
                return Ok(());
            }
        }
        self.close(&key, now)?;
        let mut v = key.fields(now);
        if let (Some(jti), Some(obj)) = (&sig.jti, v.as_object_mut()) {
            obj.insert("jti".into(), Value::String(jti.clone()));
        }
        if !self.detail(now, &v)? {
            let ck = key.count_key();
            // The first of a count window is written in full when the reserved share has room.
            let sampled = !self.counts.is_open(&ck) && self.reserved(now, &v)?;
            self.counts.add(ck, now, u64::from(!sampled));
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

    /// Writes `v` to the detail share: `false` when that share is full.
    fn detail(&mut self, now: i64, v: &Value) -> io::Result<bool> {
        match self.files.append(now, Share::Detail, &line(v)) {
            Ok(()) => {
                if let Some(since) = self.counting_since.take() {
                    let note = json!({"at": now, "event": "audit.detail_resumed",
                                      "counting_since": since});
                    self.note(now, &note)?;
                }
                Ok(true)
            }
            Err(AuditError::Full { until }) => {
                if self.counting_since.is_none() {
                    self.counting_since = Some(now);
                    let note = json!({"at": now, "event": "audit.counting_only",
                                      "detail_resumes_at": until});
                    self.note(now, &note)?;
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

    /// Writes the summary of `key`'s window, if it counted anything, and forgets the window.
    /// With detail paused, its repeats join the count window instead.
    fn close(&mut self, key: &Key, now: i64) -> io::Result<()> {
        let Some(w) = self.windows.remove(key) else {
            return Ok(());
        };
        if w.repeats > 0 && !self.detail(now, &summary(key, &w))? {
            self.counts.add(key.count_key(), now, w.repeats);
        }
        Ok(())
    }

    /// Writes the count line of each window in `keys` and forgets it. A window whose line
    /// finds no room stays open and keeps counting; its keys are returned.
    fn close_counts(&mut self, keys: Vec<CountKey>, now: i64) -> io::Result<Vec<CountKey>> {
        let mut held = Vec::new();
        for ck in keys {
            match self.counts.line(&ck) {
                Some(v) if !self.reserved(now, &v)? => held.push(ck),
                _ => self.counts.close(&ck),
            }
        }
        Ok(held)
    }

    /// At most once a minute, closes every window that has ended.
    fn sweep(&mut self, now: i64) -> io::Result<()> {
        if now < self.last_sweep.saturating_add(SWEEP_EVERY_SECS) {
            return Ok(());
        }
        let ended: Vec<Key> = self
            .windows
            .iter()
            .filter(|(_, w)| now >= w.first_at.saturating_add(REPEAT_WINDOW_SECS))
            .map(|(k, _)| k.clone())
            .collect();
        for key in &ended {
            self.close(key, now)?;
        }
        let held = self.close_counts(self.counts.ended(Some(now)), now)?;
        if !held.is_empty() {
            eprintln!(
                "signer: audit: {} count windows are held in memory until the audit has room",
                held.len()
            );
        }
        self.last_sweep = now;
        Ok(())
    }

    /// Writes out every open window, for a signer that is stopping. A count that can't be
    /// written goes to the log instead, so it is never lost silently.
    pub fn flush(&mut self, now: i64) {
        let open: Vec<(Key, Window)> = self.windows.drain().collect();
        for (key, w) in open.into_iter().filter(|(_, w)| w.repeats > 0) {
            let v = summary(&key, &w);
            match self.detail(now, &v) {
                Ok(true) => {}
                Ok(false) => self.counts.add(key.count_key(), now, w.repeats),
                Err(e) => eprintln!("signer: audit: this count could not be written ({e}): {v}"),
            }
        }
        for ck in self.counts.ended(None) {
            let Some(v) = self.counts.line(&ck) else {
                continue;
            };
            match self.reserved(now, &v) {
                Ok(true) => {}
                Ok(false) => eprintln!("signer: audit: no room for this count: {v}"),
                Err(e) => eprintln!("signer: audit: this count could not be written ({e}): {v}"),
            }
            self.counts.close(&ck);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sig(sub: &str, jti: Option<&str>) -> Signature {
        Signature {
            realm_id: "rlm_x".into(),
            kind: "access_token",
            sub: sub.into(),
            aud: "app".into(),
            kid: "k1".into(),
            caller_uid: 64101,
            jti: jti.map(Into::into),
        }
    }

    fn lines(path: &std::path::Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn repeats_of_one_key_are_counted_into_one_summary_line() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("a.jsonl");
        let mut log = AuditLog::new(path.clone(), Policy::DEFAULT);
        for i in 0..1_000 {
            log.record(100 + i / 10, &sig("u1", Some("j"))).unwrap();
        }
        log.record(150, &sig("u2", None)).unwrap();
        assert_eq!(
            lines(&path).len(),
            2,
            "only the first line of each key so far"
        );
        // The next signature after the window closes writes the summary, then a new full line.
        log.record(700, &sig("u1", Some("j2"))).unwrap();
        let got = lines(&path);
        assert_eq!(got.len(), 4, "{got:?}");
        assert_eq!(got[0]["jti"], "j");
        assert_eq!(got[1]["sub"], "u2");
        // The sweep closed u1's window (999 repeats) and u2's (nothing to summarise).
        assert_eq!(got[2]["repeats"], 999);
        assert_eq!(
            (got[2]["window_start"].as_i64(), got[2]["at"].as_i64()),
            (Some(100), Some(199))
        );
        assert_eq!(got[3]["jti"], "j2");
    }

    /// Every signature, counted from the lines: a full line is one, a summary or count line
    /// adds its `repeats`.
    fn signatures(lines: &[Value]) -> u64 {
        lines
            .iter()
            .filter(|l| l.get("event").is_none())
            .map(|l| l.get("repeats").map_or(1, |r| r.as_u64().unwrap()))
            .sum()
    }

    fn all_lines(dir: &std::path::Path) -> Vec<Value> {
        let mut out = Vec::new();
        for e in fs::read_dir(dir).unwrap() {
            out.extend(lines(&e.unwrap().path()));
        }
        out
    }

    const SMALL: Policy = Policy {
        max_bytes: 400,
        max_generations: 3,
        reserved_generations: 2,
        retain_secs: 1_000,
    };

    #[test]
    fn a_full_detail_share_counts_signatures_and_signing_continues() {
        let d = tempfile::tempdir().unwrap();
        let mut log = AuditLog::new(d.path().join("a.jsonl"), SMALL);
        for at in 0..200 {
            log.record(at, &sig(&format!("u{at}"), Some("j"))).unwrap();
        }
        assert!(log.counts_only(199));
        log.flush(200);
        let got = all_lines(d.path());
        assert_eq!(signatures(&got), 200, "{got:?}");
        assert!(got.iter().any(|l| l["event"] == "audit.counting_only"));
        let counted: Vec<&Value> = got
            .iter()
            .filter(|l| l["detail"] == "counts_only")
            .collect();
        assert_eq!(counted.len(), 1, "{got:?}");
        assert!(counted[0].get("sub").is_none());
        // The first signature of the count window is still written in full.
        let first = counted[0]["window_start"].as_i64().unwrap();
        assert!(got
            .iter()
            .any(|l| l["at"] == first && l["sub"] == format!("u{first}")));
    }

    #[test]
    fn detail_resumes_once_the_oldest_records_age_out() {
        let d = tempfile::tempdir().unwrap();
        let mut log = AuditLog::new(d.path().join("a.jsonl"), SMALL);
        let mut at = 0;
        while !log.counts_only(at) {
            log.record(at, &sig(&format!("u{at}"), None)).unwrap();
            at += 1;
        }
        log.record(2_000, &sig("late", None)).unwrap();
        assert!(!log.counts_only(2_000));
        let got = all_lines(d.path());
        assert!(got.iter().any(|l| l["event"] == "audit.detail_resumed"));
        assert!(got.iter().any(|l| l["sub"] == "late"));
    }

    #[test]
    fn open_windows_are_written_when_the_signer_stops() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("a.jsonl");
        let mut log = AuditLog::new(path.clone(), Policy::DEFAULT);
        for i in 0..5 {
            log.record(100 + i, &sig("u1", None)).unwrap();
        }
        assert_eq!(lines(&path).len(), 1);
        log.flush(110);
        let got = lines(&path);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[1]["repeats"], 4);
        assert_eq!(signatures(&got), 5);
    }
}

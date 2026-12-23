//! Append-only signature audit (spec §2.4): one canonical-JSON line per signature, except
//! that repeats of the same `(realm, kind, sub, aud, kid, caller)` within
//! [`REPEAT_WINDOW_SECS`] of its first line are counted and written as one summary line when
//! the window closes. Steady refreshing by one app therefore costs a few lines per window, not
//! one per token, and can't use up the retention that [`crate::audit_files`] keeps by time.
use std::collections::HashMap;
use std::path::PathBuf;

use nbm_types::canonical_json;
use serde_json::{json, Value};

pub use crate::audit_files::AuditError;
use crate::audit_files::{Files, Policy};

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
fn summary(key: &Key, w: &Window) -> Vec<u8> {
    let mut v = key.fields(w.last_at);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("repeats".into(), json!(w.repeats));
        obj.insert("window_start".into(), json!(w.first_at));
    }
    line(&v)
}

pub struct AuditLog {
    files: Files,
    windows: HashMap<Key, Window>,
    last_sweep: i64,
}

impl AuditLog {
    pub fn new(path: PathBuf, policy: Policy) -> Self {
        Self {
            files: Files::new(path, policy),
            windows: HashMap::new(),
            last_sweep: i64::MIN,
        }
    }

    /// Whether signing is refused at `now` because the audit has no room inside its window.
    pub fn refusing(&self, now: i64) -> bool {
        self.files.refusing(now)
    }

    /// Records one signature made at `now`. An error means the signature must not be released.
    ///
    /// # Errors
    /// `Full` while the budget is used up inside the retention window; `Io` on a write failure.
    pub fn record(&mut self, now: i64, sig: &Signature) -> Result<(), AuditError> {
        self.files.check_room(now)?;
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
        self.files.append(now, &line(&v))?;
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

    /// Writes the summary of `key`'s window, if it counted anything, and forgets the window.
    fn close(&mut self, key: &Key, now: i64) -> Result<(), AuditError> {
        if let Some(w) = self.windows.get(key) {
            if w.repeats > 0 {
                self.files.append(now, &summary(key, w))?;
            }
            self.windows.remove(key);
        }
        Ok(())
    }

    /// At most once a minute, closes every window that has ended.
    fn sweep(&mut self, now: i64) -> Result<(), AuditError> {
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
        self.last_sweep = now;
        Ok(())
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

    #[test]
    fn a_full_audit_refuses_repeats_too() {
        let d = tempfile::tempdir().unwrap();
        let policy = Policy {
            max_bytes: 200,
            max_generations: 1,
            retain_secs: 1_000,
        };
        let mut log = AuditLog::new(d.path().join("a.jsonl"), policy);
        let mut at = 0;
        let full = loop {
            match log.record(at, &sig(&format!("u{at}"), None)) {
                Ok(()) => at += 1,
                Err(e) => break e,
            }
        };
        assert!(matches!(full, AuditError::Full { .. }), "{full:?}");
        assert!(log.refusing(at));
        assert!(matches!(
            log.record(at, &sig("u0", None)),
            Err(AuditError::Full { .. })
        ));
    }
}

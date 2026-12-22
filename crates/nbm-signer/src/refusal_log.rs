//! Coalesces throttle-refusal log lines: one per `(realm, aud)` per window.
use std::collections::HashMap;

use nbm_types::RealmId;

const WINDOW_SECS: i64 = 60;
const PRUNE_AT: usize = 4096;

struct Entry {
    logged_at: i64,
    suppressed: u64,
}

#[derive(Default)]
pub struct RefusalLog {
    seen: HashMap<(RealmId, String), Entry>,
}

impl RefusalLog {
    /// Records one refusal at `now`; returns the line to log, or `None` when an
    /// earlier line for the same `(realm, aud)` is still within the window.
    pub fn note(&mut self, realm: RealmId, aud: &str, now: i64) -> Option<String> {
        if self.seen.len() > PRUNE_AT {
            self.seen
                .retain(|_, e| now.saturating_sub(e.logged_at) < WINDOW_SECS);
        }
        let key = (realm, aud.to_owned());
        let Some(e) = self.seen.get_mut(&key) else {
            self.seen.insert(
                key,
                Entry {
                    logged_at: now,
                    suppressed: 0,
                },
            );
            return Some(format!("signer: throttled realm {realm} aud {aud}"));
        };
        if now.saturating_sub(e.logged_at) < WINDOW_SECS {
            e.suppressed = e.suppressed.saturating_add(1);
            return None;
        }
        let suppressed = std::mem::take(&mut e.suppressed);
        e.logged_at = now;
        Some(format!(
            "signer: throttled realm {realm} aud {aud} ({suppressed} further refusals in the last {WINDOW_SECS}s)"
        ))
    }

    pub fn forget_realm(&mut self, realm: &RealmId) {
        self.seen.retain(|(r, _), _| r != realm);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nbm_types::Ulid;

    fn realm() -> RealmId {
        RealmId::new(Ulid::parse("01jf0000000000000000000000").unwrap())
    }

    #[test]
    fn throttle_log_coalesced() {
        let mut log = RefusalLog::default();
        let lines: Vec<String> = (0..300)
            .filter_map(|_| log.note(realm(), "cl_a", 1000))
            .collect();
        assert!(lines.len() <= 2, "{lines:?}");
        assert_eq!(lines.len(), 1);
        // another audience logs on its own
        assert!(log.note(realm(), "cl_b", 1000).is_some());
        // after the window: one line carrying the suppressed count
        assert!(log.note(realm(), "cl_a", 1059).is_none());
        let line = log.note(realm(), "cl_a", 1060).unwrap();
        assert!(line.contains("300 further"), "{line}");
        assert!(log.note(realm(), "cl_a", 1061).is_none());
    }
}

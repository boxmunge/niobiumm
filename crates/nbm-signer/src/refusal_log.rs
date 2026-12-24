//! Coalesces throttle-refusal log lines: one per `(realm, aud)` per window, in a fixed-size table.
use nbm_types::RealmId;

const WINDOW_SECS: i64 = 60;
/// Slots allocated once; refusals for further auds share one overflow counter.
pub const MAX_ENTRIES: usize = 64;

struct Entry {
    realm: RealmId,
    aud: String,
    logged_at: i64,
    suppressed: u64,
}

#[derive(Default)]
pub struct RefusalLog {
    seen: Vec<Entry>,
    overflow_logged_at: Option<i64>,
    overflow_suppressed: u64,
}

impl RefusalLog {
    /// Records one refusal at `now`; returns the line to log, or `None` when an
    /// earlier line for the same `(realm, aud)` is still within the window.
    pub fn note(&mut self, realm: RealmId, aud: &str, now: i64) -> Option<String> {
        if let Some(e) = self
            .seen
            .iter_mut()
            .find(|e| e.realm == realm && e.aud == aud)
        {
            if now.saturating_sub(e.logged_at) < WINDOW_SECS {
                e.suppressed = e.suppressed.saturating_add(1);
                return None;
            }
            let suppressed = std::mem::take(&mut e.suppressed);
            e.logged_at = now;
            return Some(format!(
                "signer: throttled realm {realm} aud {aud} ({suppressed} further refusals in the last {WINDOW_SECS}s)"
            ));
        }
        if self.seen.len() >= MAX_ENTRIES {
            self.seen
                .retain(|e| now.saturating_sub(e.logged_at) < WINDOW_SECS);
        }
        if self.seen.len() >= MAX_ENTRIES {
            return self.note_overflow(now);
        }
        if self.seen.capacity() == 0 {
            self.seen.reserve_exact(MAX_ENTRIES);
        }
        self.seen.push(Entry {
            realm,
            aud: aud.to_owned(),
            logged_at: now,
            suppressed: 0,
        });
        Some(format!("signer: throttled realm {realm} aud {aud}"))
    }

    fn note_overflow(&mut self, now: i64) -> Option<String> {
        match self.overflow_logged_at {
            Some(at) if now.saturating_sub(at) < WINDOW_SECS => {
                self.overflow_suppressed = self.overflow_suppressed.saturating_add(1);
                None
            }
            _ => {
                let n = std::mem::take(&mut self.overflow_suppressed).saturating_add(1);
                self.overflow_logged_at = Some(now);
                Some(format!(
                    "signer: throttled further auds ({n} refusals in the last {WINDOW_SECS}s)"
                ))
            }
        }
    }

    pub fn forget_realm(&mut self, realm: &RealmId) {
        self.seen.retain(|e| &e.realm != realm);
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

    #[test]
    fn many_auds_stay_within_a_fixed_table() {
        let mut log = RefusalLog::default();
        let lines = (0..10_000u32)
            .filter_map(|i| log.note(realm(), &format!("cl_{i:026}"), 1000))
            .count();
        assert_eq!(lines, MAX_ENTRIES + 1);
        assert_eq!(log.seen.len(), MAX_ENTRIES);
        assert_eq!(log.seen.capacity(), MAX_ENTRIES);
        // still inside the window: further auds stay coalesced
        assert!(log.note(realm(), "cl_new", 1030).is_none());
        // after the window the table frees up and logs normally again
        assert!(log.note(realm(), "cl_new", 1060).is_some());
        assert_eq!(log.seen.len(), 1);
    }
}

//! Token-bucket rate limits (spec §2.4): 20/s per (realm, aud) with burst 100,
//! 200/s per realm, and the "throttled" health flag.
use std::collections::HashMap;

use nbm_types::RealmId;

const AUD_RATE: u64 = 20;
const AUD_BURST: u64 = 100;
const REALM_RATE: u64 = 200;
const REALM_BURST: u64 = 200;
const QUIET_SECS: i64 = 60;
const PRUNE_AT: usize = 4096;

#[derive(Clone, Copy)]
struct Bucket {
    tokens: u64,
    stamp: i64,
}

impl Bucket {
    fn refilled(self, now: i64, rate: u64, burst: u64) -> Self {
        let elapsed = u64::try_from(now.saturating_sub(self.stamp)).unwrap_or(0);
        Self {
            tokens: self
                .tokens
                .saturating_add(elapsed.saturating_mul(rate))
                .min(burst),
            stamp: now.max(self.stamp),
        }
    }
}

#[derive(Default)]
pub struct Limits {
    auds: HashMap<(RealmId, String), Bucket>,
    realms: HashMap<RealmId, Bucket>,
    last_throttled: Option<i64>,
    realm_throttled: HashMap<RealmId, i64>,
}

impl Limits {
    /// Takes one token from both buckets, or takes none and returns `false`.
    pub fn allow(&mut self, realm: RealmId, aud: &str, now: i64) -> bool {
        if self.auds.len() > PRUNE_AT {
            self.auds
                .retain(|_, b| b.refilled(now, AUD_RATE, AUD_BURST).tokens < AUD_BURST);
        }
        let full = |burst| Bucket {
            tokens: burst,
            stamp: now,
        };
        let key = (realm, aud.to_owned());
        let a = self
            .auds
            .get(&key)
            .copied()
            .unwrap_or_else(|| full(AUD_BURST))
            .refilled(now, AUD_RATE, AUD_BURST);
        let r = self
            .realms
            .get(&realm)
            .copied()
            .unwrap_or_else(|| full(REALM_BURST))
            .refilled(now, REALM_RATE, REALM_BURST);
        if a.tokens == 0 || r.tokens == 0 {
            self.auds.insert(key, a);
            self.realms.insert(realm, r);
            self.last_throttled = Some(now);
            self.realm_throttled.insert(realm, now);
            return false;
        }
        self.auds.insert(
            key,
            Bucket {
                tokens: a.tokens.saturating_sub(1),
                ..a
            },
        );
        self.realms.insert(
            realm,
            Bucket {
                tokens: r.tokens.saturating_sub(1),
                ..r
            },
        );
        true
    }

    /// True until 60 quiet seconds have passed since the last refusal.
    pub fn throttled(&self, now: i64) -> bool {
        self.last_throttled
            .is_some_and(|t| now.saturating_sub(t) < QUIET_SECS)
    }

    /// Realms refused within the last 60 seconds, in id order.
    pub fn throttled_realms(&mut self, now: i64) -> Vec<RealmId> {
        self.realm_throttled
            .retain(|_, t| now.saturating_sub(*t) < QUIET_SECS);
        let mut v: Vec<RealmId> = self.realm_throttled.keys().copied().collect();
        v.sort();
        v
    }

    pub fn forget_realm(&mut self, realm: &RealmId) {
        self.realm_throttled.remove(realm);
        self.realms.remove(realm);
        self.auds.retain(|(r, _), _| r != realm);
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
    fn burst_then_refill_then_quiet() {
        let mut l = Limits::default();
        let r = realm();
        assert!((0..100).all(|_| l.allow(r, "a", 1000)));
        assert!(!l.allow(r, "a", 1000));
        assert!(l.throttled(1000));
        assert!(l.allow(r, "b", 1000));
        assert!(l.allow(r, "a", 1001));
        assert!(l.throttled(1059));
        assert!(!l.throttled(1061));
        assert_eq!(l.throttled_realms(1059), vec![r]);
        assert!(l.throttled_realms(1061).is_empty());
    }
}

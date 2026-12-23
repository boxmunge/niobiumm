//! Token-bucket rate limits (spec §2.4): 20/s per (realm, aud) with burst 100,
//! 200/s per realm, and the "throttled" health flag. Also the bound on open connections per
//! caller, which with [`MAX_LINE`] bounds what connections can hold in memory.
use std::collections::HashMap;
use std::sync::Arc;

use nbm_types::RealmId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Longest request line the signer reads.
pub const MAX_LINE: usize = 64 * 1024;
/// Most connections open at once from front, from admin, and from the signer's own uid (its
/// health check). Each caller has its own share, so one can't crowd out another.
pub const FRONT_CONNECTIONS: usize = nbm_proto::SIGNER_FRONT_CONNECTIONS;
pub const ADMIN_CONNECTIONS: usize = 16;
pub const OWN_CONNECTIONS: usize = 4;
/// What one connection may hold at most: a request line and its read buffer.
const PER_CONNECTION: usize = MAX_LINE + 8 * 1024;
// Every connection at its largest stays well inside the signer's 32 MiB.
const _: () = assert!(
    (FRONT_CONNECTIONS + ADMIN_CONNECTIONS + OWN_CONNECTIONS) * PER_CONNECTION <= 8 * 1024 * 1024
);

/// Which share of the connections a caller uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    Front,
    Admin,
    Own,
}

/// The open-connection shares.
pub struct Connections {
    front: Arc<Semaphore>,
    admin: Arc<Semaphore>,
    own: Arc<Semaphore>,
}

impl Default for Connections {
    fn default() -> Self {
        Self {
            front: Arc::new(Semaphore::new(FRONT_CONNECTIONS)),
            admin: Arc::new(Semaphore::new(ADMIN_CONNECTIONS)),
            own: Arc::new(Semaphore::new(OWN_CONNECTIONS)),
        }
    }
}

impl Connections {
    /// A place for one more connection in `share`, held until the permit drops; `None` when
    /// the share is in use.
    pub fn admit(&self, share: Share) -> Option<OwnedSemaphorePermit> {
        let s = match share {
            Share::Front => &self.front,
            Share::Admin => &self.admin,
            Share::Own => &self.own,
        };
        s.clone().try_acquire_owned().ok()
    }

    /// The most connections `share` may have open.
    pub const fn most(share: Share) -> usize {
        match share {
            Share::Front => FRONT_CONNECTIONS,
            Share::Admin => ADMIN_CONNECTIONS,
            Share::Own => OWN_CONNECTIONS,
        }
    }
}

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

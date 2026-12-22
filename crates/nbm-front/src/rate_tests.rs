#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use crate::cache::fixtures::{realm, sample_config, REALM_A, REALM_B};
use crate::cache::restore::Opened;
use crate::cache::store::RealmStores;
use crate::log::Logger;
use crate::rate_browser::{BrowserFailures, BrowserKey};
use nbm_store::witness::write_gen;
use nbm_store::{create_store, Pool};
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_types::paths::Paths;
use nbm_types::Clock;
use std::fs;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const GEN: [u8; 32] = [0x5a; 32];
/// A multiple of every window the buckets use, so tests know where a window starts.
const T0: i64 = 1_700_000_400;

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct Env {
    _root: tempfile::TempDir,
    paths: Paths,
    clock: Arc<TestClock>,
    stores: RealmStores,
    pool_rt: tokio::runtime::Runtime,
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

fn env() -> Env {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path().canonicalize().unwrap());
    fs::create_dir_all(paths.stores_dir()).unwrap();
    fs::create_dir_all(paths.witness_dir()).unwrap();
    for id in [REALM_A, REALM_B] {
        let id = realm(id);
        create_store(&paths.store(&id), &id, GEN).unwrap();
        write_gen(&paths.witness_dir(), &id, GEN).unwrap();
    }
    let (logger, _) = Logger::capture();
    let stores =
        RealmStores::new(paths.clone(), Pool::new(), logger, Duration::from_secs(300)).unwrap();
    Env {
        _root: root,
        paths,
        clock: Arc::new(TestClock(AtomicI64::new(T0))),
        stores,
        pool_rt: rt(),
    }
}

impl Env {
    fn ctx(&self, id: &str, slug: &str) -> RealmCtx {
        self.ctx_logged(id, slug).0
    }

    fn ctx_logged(&self, id: &str, slug: &str) -> (RealmCtx, crate::log::Captured) {
        let id = realm(id);
        let (store, opened) = self.pool_rt.block_on(self.stores.get(&id)).unwrap();
        let Opened::Ready {
            restore_epoch,
            rate_salt,
        } = opened
        else {
            panic!("not ready: {opened:?}")
        };
        let config = sample_config(&id.to_string(), slug, "auth.example.com", &[]);
        let (logger, cap) = Logger::capture();
        let ctx = RealmCtx {
            realm_id: id,
            slug: config.realm.slug.clone(),
            host: config.realm.auth_host.clone(),
            config: Arc::new(config),
            store,
            restore_epoch,
            rate_salt,
            clock: self.clock.clone(),
            logger,
            browser_failures: Arc::default(),
        };
        (ctx, cap)
    }

    fn store_path(&self, id: &str) -> PathBuf {
        self.paths.store(&realm(id))
    }

    fn set_now(&self, t: i64) {
        self.clock.0.store(t, Ordering::Relaxed);
    }

    fn hashes(&self, ctx: &RealmCtx) -> Vec<Vec<u8>> {
        self.pool_rt
            .block_on(ctx.store.read(|tx| {
                let mut s = tx
                    .prepare("SELECT key_hash FROM rate_buckets ORDER BY rowid")
                    .unwrap();
                Ok(s.query_map([], |r| r.get(0))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect())
            }))
            .unwrap()
    }
}

fn ip(s: &str) -> RateKey {
    RateKey::Ip(crate::mw::client_ip::ClientIp(s.parse().unwrap()).rate_key())
}

/// A distinct address key per `n`.
fn nth(n: u32) -> RateKey {
    ip(&std::net::Ipv4Addr::from(0x0a00_0000_u32.wrapping_add(n)).to_string())
}

fn secs(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap()
}

#[test]
fn ip_failure_bucket_throttles_at_300() {
    let e = env();
    let ctx = e.ctx(REALM_A, "shop");
    let key = ip("203.0.113.9");
    let b = FailureBucket::CeremonyFinishIp;
    for _ in 0..299 {
        assert_eq!(
            e.pool_rt.block_on(record_failure(&ctx, b, &key)).unwrap(),
            Decision::Allowed
        );
    }
    assert!(matches!(
        e.pool_rt.block_on(record_failure(&ctx, b, &key)).unwrap(),
        Decision::Throttled { .. }
    ));
    let Decision::Throttled { retry_after } =
        e.pool_rt.block_on(check_failure(&ctx, b, &key)).unwrap()
    else {
        panic!("the address must be blocked")
    };
    assert_eq!(retry_after, 600, "blocked until the window ends");
    // The next window starts clean.
    e.set_now(T0 + 600);
    assert_eq!(
        e.pool_rt.block_on(check_failure(&ctx, b, &key)).unwrap(),
        Decision::Allowed
    );
}

#[test]
fn browser_counter_throttles_at_10_and_resets_with_its_window() {
    let f = BrowserFailures::new();
    let r = realm(REALM_A);
    let k = BrowserKey([4; 32]);
    for _ in 0..9 {
        assert_eq!(f.record(&r, &k, T0 + 100), Decision::Allowed);
    }
    assert_eq!(f.check(&r, &k, T0 + 100), Decision::Allowed);
    assert_eq!(
        f.record(&r, &k, T0 + 100),
        Decision::Throttled { retry_after: 500 }
    );
    assert_eq!(
        f.check(&r, &k, T0 + 100),
        Decision::Throttled { retry_after: 500 }
    );
    assert_eq!(
        f.check(&r, &BrowserKey([5; 32]), T0 + 100),
        Decision::Allowed
    );
    assert_eq!(f.check(&r, &k, T0 + 600), Decision::Allowed);
}

#[test]
fn browser_map_is_bounded_and_never_refuses() {
    let f = BrowserFailures::new();
    let r = realm(REALM_A);
    for i in 0..u32::try_from(MAX_VOLUME_KEYS).unwrap() {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        assert_eq!(f.record(&r, &BrowserKey(k), T0), Decision::Allowed);
    }
    assert_eq!(f.len(&r), MAX_VOLUME_KEYS);
    // A new key in a later window evicts and is counted; the map stays at its bound.
    assert_eq!(
        f.record(&r, &BrowserKey([0xee; 32]), T0 + 600),
        Decision::Allowed
    );
    assert!(f.len(&r) <= MAX_VOLUME_KEYS);
    // Even with every entry in the same window, a new key is accepted by evicting the oldest.
    for i in 0..u32::try_from(MAX_VOLUME_KEYS).unwrap() {
        let mut k = [1u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        f.record(&r, &BrowserKey(k), T0 + 600);
    }
    assert_eq!(f.len(&r), MAX_VOLUME_KEYS);
    assert_eq!(
        f.record(&r, &BrowserKey([0xdd; 32]), T0 + 600),
        Decision::Allowed
    );
    assert_eq!(f.len(&r), MAX_VOLUME_KEYS);
}

#[test]
fn buckets_have_their_own_limits_and_keys() {
    let e = env();
    let ctx = e.ctx(REALM_A, "shop");
    let client = RateKey::Client(ClientId::parse("cl_01jf0000000000000000000002").unwrap());
    let b = FailureBucket::ClientAuthClient;
    for _ in 0..4 {
        assert_eq!(
            e.pool_rt
                .block_on(record_failure(&ctx, b, &client))
                .unwrap(),
            Decision::Allowed
        );
    }
    assert!(matches!(
        e.pool_rt
            .block_on(record_failure(&ctx, b, &client))
            .unwrap(),
        Decision::Throttled { retry_after: 60 }
    ));
    // The same bucket refuses the wrong kind of key, loudly.
    assert!(e
        .pool_rt
        .block_on(check_failure(&ctx, b, &ip("1.2.3.4")))
        .is_err());
    assert!(e
        .pool_rt
        .block_on(record_failure(&ctx, FailureBucket::ClientAuthIp, &client))
        .is_err());
}

#[test]
fn success_never_counted() {
    let e = env();
    let ctx = e.ctx(REALM_A, "shop");
    let key = ip("203.0.113.9");
    let path = e.store_path(REALM_A);
    let before = StoreSnapshot::take(&path);
    for b in [
        FailureBucket::CeremonyFinishIp,
        FailureBucket::InviteInvalidIp,
        FailureBucket::ClientAuthIp,
    ] {
        e.pool_rt.block_on(check_failure(&ctx, b, &key)).unwrap();
    }
    before.assert_unchanged_except(&StoreSnapshot::take(&path), &[]);
    e.pool_rt
        .block_on(record_failure(&ctx, FailureBucket::InviteInvalidIp, &key))
        .unwrap();
    let after = StoreSnapshot::take(&path);
    before.assert_anonymous_writes_only(&after);
    assert_ne!(before, after, "a recorded failure is the one write");
}

#[test]
fn full_bucket_table_fails_open_loudly() {
    let e = env();
    let (ctx, cap) = e.ctx_logged(REALM_A, "shop");
    let key = ip("203.0.113.9");
    let b = FailureBucket::CeremonyFinishIp;
    e.pool_rt.block_on(record_failure(&ctx, b, &key)).unwrap();
    e.pool_rt
        .block_on(ctx.store.write(|tx| {
            let mut s = tx
                .prepare(
                    "INSERT INTO rate_buckets (key_hash, window_start, count) VALUES (?1, 0, 1)",
                )
                .unwrap();
            for i in 0..(MAX_BUCKET_ROWS - 1) {
                s.execute([i.to_be_bytes().repeat(8)]).unwrap();
            }
            Ok(())
        }))
        .unwrap();
    let rows = |c: &RealmCtx| -> i64 {
        e.pool_rt
            .block_on(c.store.read(|tx| {
                Ok(tx
                    .query_row("SELECT COUNT(*) FROM rate_buckets", [], |r| r.get(0))
                    .unwrap())
            }))
            .unwrap()
    };
    assert_eq!(rows(&ctx), 50_000);
    // A new key is neither refused nor counted, and the table stays at its bound.
    assert_eq!(
        e.pool_rt
            .block_on(record_failure(&ctx, b, &ip("198.51.100.1")))
            .unwrap(),
        Decision::Allowed
    );
    assert_eq!(rows(&ctx), 50_000);
    assert_eq!(
        e.pool_rt
            .block_on(check_failure(
                &ctx,
                FailureBucket::ClientAuthIp,
                &ip("198.51.100.2")
            ))
            .unwrap(),
        Decision::Allowed
    );
    // An existing row still counts up, and still throttles at its limit.
    for _ in 0..298 {
        assert_eq!(
            e.pool_rt.block_on(record_failure(&ctx, b, &key)).unwrap(),
            Decision::Allowed
        );
    }
    assert!(matches!(
        e.pool_rt.block_on(record_failure(&ctx, b, &key)).unwrap(),
        Decision::Throttled { .. }
    ));
    assert_eq!(rows(&ctx), 50_000);
    assert!(
        cap.lines().iter().any(|l| l["event"] == "rate_table_full"),
        "the table-full condition is logged"
    );
}

#[test]
fn key_hash_salted_per_realm() {
    let e = env();
    let a = e.ctx(REALM_A, "shop");
    let b = e.ctx(REALM_B, "cafe");
    assert_ne!(a.rate_salt, b.rate_salt);
    let key = ip("203.0.113.9");
    let bucket = FailureBucket::InviteInvalidIp;
    e.pool_rt
        .block_on(record_failure(&a, bucket, &key))
        .unwrap();
    e.pool_rt
        .block_on(record_failure(&b, bucket, &key))
        .unwrap();
    let ha = e.hashes(&a);
    let hb = e.hashes(&b);
    assert_eq!(ha.len(), 1);
    assert_ne!(ha, hb);
    assert!(
        !ha[0].windows(4).any(|w| w == b"203."),
        "no raw address in the hash"
    );
    // The same key in another bucket hashes differently within one realm.
    e.pool_rt
        .block_on(record_failure(&a, FailureBucket::CeremonyFinishIp, &key))
        .unwrap();
    let ha = e.hashes(&a);
    assert_eq!(ha.len(), 2);
    assert_ne!(ha[0], ha[1]);
}

#[test]
fn volume_limiter_limits_per_key_and_window() {
    let l = VolumeLimiter::new(secs(60));
    let r = realm(REALM_A);
    let k = nth(1);
    for _ in 0..3 {
        assert_eq!(l.allow(&r, &k, 120, 3), Decision::Allowed);
    }
    assert_eq!(
        l.allow(&r, &k, 130, 3),
        Decision::Throttled { retry_after: 50 }
    );
    assert_eq!(l.allow(&r, &nth(2), 130, 3), Decision::Allowed);
    assert_eq!(l.allow(&realm(REALM_B), &k, 130, 3), Decision::Allowed);
    assert_eq!(l.allow(&r, &k, 180, 3), Decision::Allowed);
}

#[test]
fn volume_limiter_caps_keys() {
    let l = VolumeLimiter::new(secs(60));
    let r = realm(REALM_A);
    let max = u32::try_from(MAX_VOLUME_KEYS).unwrap();
    for i in 0..max {
        assert_eq!(l.allow(&r, &nth(i), 120, 5), Decision::Allowed);
    }
    assert_eq!(l.keys(&r), MAX_VOLUME_KEYS);
    // An older window is dropped first when a new key finds the table full.
    assert_eq!(l.allow(&r, &nth(max), 180, 5), Decision::Allowed);
    assert_eq!(l.keys(&r), 1);
    // Within one window the whole window is the oldest: memory stays bounded.
    for i in 0..=max {
        l.allow(&r, &nth(max.wrapping_add(1).wrapping_add(i)), 180, 5);
    }
    assert!(l.keys(&r) <= MAX_VOLUME_KEYS);
}

#[test]
fn volume_limiters_use_the_documented_limits() {
    let l = VolumeLimiters::new();
    let r = realm(REALM_A);
    let k = nth(1);
    let client =
        RateKey::Client(nbm_types::ClientId::parse("cl_01jf0000000000000000000002").unwrap());
    for _ in 0..30 {
        assert_eq!(
            l.gate_callback.allow(&r, &k, 0, GATE_CALLBACK),
            Decision::Allowed
        );
    }
    for _ in 0..300 {
        assert_eq!(l.ceremony_start.allow(&r, &k, 0, 300), Decision::Allowed);
    }
    assert!(matches!(
        l.ceremony_start.allow(&r, &k, 0, 300),
        Decision::Throttled { .. }
    ));
    for _ in 0..600 {
        assert_eq!(l.authorize.allow(&r, &k, 0, 600), Decision::Allowed);
    }
    assert!(matches!(
        l.authorize.allow(&r, &k, 0, 600),
        Decision::Throttled { .. }
    ));
    for _ in 0..300 {
        assert_eq!(
            l.token_per_client.allow(&r, &client, 0, TOKEN_PER_CLIENT),
            Decision::Allowed
        );
    }
    assert!(matches!(
        l.token_per_client.allow(&r, &client, 0, TOKEN_PER_CLIENT),
        Decision::Throttled { .. }
    ));
    for _ in 0..600 {
        assert_eq!(l.userinfo.allow(&r, &k, 0, USERINFO), Decision::Allowed);
    }
    assert!(matches!(
        l.userinfo.allow(&r, &k, 0, USERINFO),
        Decision::Throttled { .. }
    ));
}

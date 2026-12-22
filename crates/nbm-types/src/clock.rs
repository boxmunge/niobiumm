//! Time source. Production code takes `&dyn Clock` so tests can move time.
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch.
pub trait Clock {
    fn now(&self) -> i64;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[allow(clippy::expect_used)] // A clock outside i64 seconds is unrecoverable; fail loudly.
    fn now(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).expect("system clock beyond i64 seconds"),
            Err(e) => i64::try_from(e.duration().as_secs())
                .ok()
                .and_then(i64::checked_neg)
                .expect("system clock beyond i64 seconds"),
        }
    }
}

/// The system clock shifted by a fixed number of seconds. Test builds only.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy)]
pub struct OffsetClock {
    offset: i64,
}

#[cfg(feature = "test-hooks")]
impl OffsetClock {
    #[must_use]
    pub fn new(offset_seconds: i64) -> Self {
        Self {
            offset: offset_seconds,
        }
    }
}

#[cfg(feature = "test-hooks")]
impl Clock for OffsetClock {
    #[allow(clippy::expect_used)]
    fn now(&self) -> i64 {
        SystemClock
            .now()
            .checked_add(self.offset)
            .expect("clock offset overflows i64")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_clock_is_recent() {
        assert!(SystemClock.now() > 1_700_000_000);
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn offset_clock_shifts() {
        let d = OffsetClock::new(1000).now() - SystemClock.now();
        assert!((999..=1001).contains(&d));
    }
}

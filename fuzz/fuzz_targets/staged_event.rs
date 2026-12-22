#![no_main]
//! The staged-event parser, the front→admin trust boundary (spec §18.3, staged event).
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{fixture_realm, timed};
use nbm_journal::{StagedEvent, MAX_STAGED_BYTES};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        timed(|| {
            if let Ok(e) = StagedEvent::parse(data) {
                assert!(data.len() <= MAX_STAGED_BYTES, "{} bytes accepted", data.len());
                assert!(e.event.front_may_stage(), "admin-only {:?} accepted", e.event);
                let _ = e.details();
            }
        });
    }
);

#![no_main]
//! `realm.apply` argument parsing and validation (spec §18.3, socket and realm.apply): JSON
//! args are refused with a complete error pointing under `/args`, or accepted, as a create
//! and as an update of the fixture realm.
use libfuzzer_sys::fuzz_target;
use nbm_admin::fuzz_api::realm_apply_validate;
use nbm_fuzz::{assert_complete, fixture_realm, timed};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        // The envelope parser owns non-JSON lines (socket_line).
        let Ok(args) = serde_json::from_slice::<serde_json::Value>(data) else { return };
        timed(|| {
            for current in [None, Some(fixture_realm())] {
                if let Err(e) = realm_apply_validate(&args, current) {
                    assert_complete(&e);
                    if let Some(f) = &e.field {
                        assert!(f.starts_with("/args"), "field {f:?} is not under /args: {e:?}");
                    }
                }
            }
        });
    }
);

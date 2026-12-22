#![no_main]
//! `restore.finalise` argument parsing (spec §18.3, socket and realm.apply): JSON args
//! are refused with a complete error pointing under `/args`, or accepted.
use libfuzzer_sys::fuzz_target;
use nbm_admin::fuzz_api::finalise_args;
use nbm_fuzz::{assert_complete, fixture_realm, timed};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        // The envelope parser owns non-JSON lines (socket_line).
        let Ok(args) = serde_json::from_slice::<serde_json::Value>(data) else { return };
        timed(|| {
            if let Err(e) = finalise_args(&args) {
                assert_complete(&e);
                let f = e.field.as_deref().unwrap_or("");
                assert!(f.starts_with("/args"), "field {f:?} is not under /args: {e:?}");
            }
        });
    }
);

#![no_main]
//! The intent record readers (spec §18.3, intent record): admin's `read_intent` and front's
//! `intent_op`, through their real path API against a scratch witness directory.
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{fixture_realm, fixture_realm_id, reset_scratch, scratch, timed, write_scratch};
use nbm_journal::read_intent;
use nbm_store::witness::{intent_op, witness_intent_path};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        reset_scratch();
        let id = fixture_realm_id();
        let path = witness_intent_path(scratch(), id);
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_else(|| panic!("fixture: intent path"));
        write_scratch(name, data);
        timed(|| {
            if let Ok(Some(r)) = read_intent(scratch(), id) {
                assert!(r.lines.iter().all(|l| &l.realm_id == id), "a line in another realm");
            }
            let _ = intent_op(scratch(), id);
        });
    }
);

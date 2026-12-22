#![no_main]
//! Fuzz target for the admin socket's request-line parser: any byte string must parse into
//! a request or a refusal carrying a complete error, never panic. A `realm.apply` request's
//! args also go through apply validation.
use libfuzzer_sys::fuzz_target;
use nbm_admin::envelope::{parse_request, Op};
use nbm_admin::fuzz_api::realm_apply_validate;
use nbm_fuzz::{assert_complete, fixture_realm, timed};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        timed(|| match parse_request(data) {
            Ok(req) => {
                assert!(!req.id.is_empty());
                if req.op == Op::RealmApply {
                    if let Err(e) = realm_apply_validate(&req.args, None) {
                        assert_complete(&e);
                    }
                }
            }
            Err(refusal) => {
                assert_complete(&refusal.error);
            }
        });
    }
);

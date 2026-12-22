#![no_main]
//! The fast journal line parser against the reference parser it replaced: on every input
//! the same verdict (accepted, too new, or bad with the same reason) and, when accepted, the
//! same line and hash.
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{fixture_realm, timed};
use nbm_journal::fuzz_api::{parse_line, parse_line_reference};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        timed(|| {
            assert_eq!(parse_line(data), parse_line_reference(data), "the parsers disagree");
        });
    }
);

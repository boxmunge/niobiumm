#![no_main]
//! The journal line parser (spec §18.3, journal line): a line that parses is canonical, so
//! it serialises back to exactly its input, and its hash is the hash rule's.
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{fixture_realm, timed};
use nbm_journal::fuzz_api::{parse_line, parse_line_reference};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        timed(|| {
            if let Ok((l, hash)) = parse_line(data) {
                assert_eq!(l.to_line_bytes(), [data, b"\n"].concat(), "a parsed line is not canonical");
                let want = parse_line_reference(data).map(|(_, h)| h);
                assert_eq!(Ok(hash), want, "the parse's hash is not the hash rule's");
            }
        });
    }
);

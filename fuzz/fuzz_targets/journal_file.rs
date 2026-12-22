#![no_main]
//! The realm journal file reader (spec §18.3, journal), through its real path API against a
//! scratch file.
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{fixture_realm, fixture_realm_id, reset_scratch, timed, write_scratch};
use nbm_journal::{JournalError, JournalFile};

fn expected(e: &JournalError) {
    assert!(
        matches!(
            e,
            JournalError::Torn { .. }
                | JournalError::TooNew { .. }
                | JournalError::Corrupt { .. }
                | JournalError::Io { .. }
        ),
        "unexpected journal error: {e:?}"
    );
}

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        reset_scratch();
        let p = write_scratch(&format!("{}.jsonl", fixture_realm_id()), data);
        timed(|| {
            let chain = JournalFile::verify_chain(&p);
            let summary = JournalFile::summarise(&p);
            match (&chain, &summary) {
                (Ok(h), Ok(s)) => assert_eq!(*h, s.head, "verify_chain and summarise disagree"),
                (Ok(_), Err(e)) => panic!("verify_chain passed but summarise failed: {e:?}"),
                (Err(e), _) => expected(e),
            }
            if let Err(e) = &summary {
                expected(e);
            }
            if let Err(e) = JournalFile::last_applied_config(&p) {
                expected(&e);
            }
        });
    }
);

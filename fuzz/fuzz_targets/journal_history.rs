#![no_main]
//! The journal history reader (spec §18.3, journal): up to 4 files split on
//! `\n\0\0\n`. The last is the current `<realm>.jsonl`, the earlier ones superseded files it
//! may link back to. `History::open` and `for_each` run through their real path API against
//! the scratch directory.
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{
    assert_complete, assert_in_scratch, fixture_realm, fixture_realm_id, reset_scratch, scratch,
    timed, write_scratch_all,
};
use nbm_journal::history::{superseded_name, History};
use nbm_journal::JournalError;

const SEP: &[u8] = b"\n\0\0\n";
const MAX_FILES: usize = 4;

fn parts(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = data;
    while out.len() < MAX_FILES - 1 {
        match rest.windows(SEP.len()).position(|w| w == SEP) {
            Some(i) => {
                out.push(&rest[..i]);
                rest = &rest[i + SEP.len()..];
            }
            None => break,
        }
    }
    out.push(rest);
    out
}

/// Every path an error names lies directly inside the scratch directory.
fn inside(e: &JournalError) {
    let path = match e {
        JournalError::Io { path, .. }
        | JournalError::Locked { path }
        | JournalError::Torn { path, .. }
        | JournalError::TooNew { path, .. }
        | JournalError::Corrupt { path, .. }
        | JournalError::BehindWitness { path, .. }
        | JournalError::WitnessMismatch { path, .. }
        | JournalError::BadRecord { path, .. } => path,
    };
    assert_in_scratch(path);
}

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        reset_scratch();
        let id = fixture_realm_id();
        let files = parts(data);
        let (current, older) = files.split_last().unwrap_or_else(|| panic!("fixture: no parts"));
        let mut named: Vec<(String, &[u8])> = (older.iter().enumerate())
            .map(|(i, body)| (superseded_name(id, &format!("20260101T00000{i}Z")), *body))
            .collect();
        named.push((format!("{id}.jsonl"), current));
        write_scratch_all(&named);
        timed(|| match History::open(scratch(), id) {
            Ok(Some(h)) => {
                assert!(h.files().len() <= files.len(), "{} files from {} parts", h.files().len(), files.len());
                h.files().iter().for_each(|p| assert_in_scratch(p));
                let mut last: Option<u64> = None;
                let walked = h.for_each(|_, line| {
                    assert!(last.is_none_or(|s| line.seq > s), "seq {} after {last:?}", line.seq);
                    last = Some(line.seq);
                    Ok(())
                });
                match walked {
                    Ok(()) => assert_eq!(last.unwrap_or(0), h.head().seq, "walk ended off the head"),
                    Err(e) => assert_complete(&e),
                }
            }
            Ok(None) => {}
            Err(e) => inside(&e),
        });
    }
);

#![no_main]
//! The realm configuration file reader (spec §18.3, configuration file), through its real
//! path API against a scratch file.
use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{
    assert_complete, fixture_realm, fixture_realm_id, reset_scratch, timed, write_scratch,
};
use nbm_store::{read_config, RealmConfig};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        reset_scratch();
        let id = fixture_realm_id();
        let path = write_scratch(&RealmConfig::file_name(id), data);
        timed(|| match read_config(&path, id) {
            Ok(cfg) => {
                let _ = cfg.realm.effective_limits();
                assert!(cfg.journal_view().is_ok(), "journal view failed");
                assert_eq!(&cfg.realm.realm_id, id);
            }
            Err(e) => {
                assert_complete(&e);
                let p = path.display().to_string();
                assert!(e.message.starts_with(&p), "message {:?} does not name {p}", e.message);
            }
        });
    }
);

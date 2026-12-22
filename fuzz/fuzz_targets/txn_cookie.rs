#![no_main]
//! Transaction cookies (spec §18.3, cookies). Byte 0: bit 0 the purpose, bit 1
//! wrapped (the rest is MACed with the process key, reaching post-MAC parsing) or raw (the
//! rest is the cookie value), bit 2 a restore epoch.
//!
//! Raw mode is a no-panic check only: the key is random per process, so a fuzzer can't forge
//! a MAC and the post-MAC properties are reached through wrapped mode.
//!
//! With `NBM_FUZZ_EXPECT_SOME=1` every wrapped input must open (`txn_wrap_round_trips`).
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nbm_front::cookies::{TxnExpect, TxnPurpose};
use nbm_fuzz::{fixture_realm, fixture_realm_id, mac_key, timed};
use nbm_types::Host;

const NOW: i64 = 1_800_000_000;
const EPOCH: i64 = 1_700_000_000;

fn expect_some() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("NBM_FUZZ_EXPECT_SOME").is_ok_and(|v| v == "1"))
}

fuzz_target!(
    init: {
        fixture_realm();
        mac_key();
    },
    |data: &[u8]| {
        let Some((&mode, rest)) = data.split_first() else { return };
        let purpose = if mode & 1 == 0 { TxnPurpose::Authz } else { TxnPurpose::GateTxn };
        let wrapped = mode & 2 != 0;
        let restore_epoch = (mode & 4 != 0).then_some(EPOCH);
        let host = fixture_realm().realm.auth_host.clone();
        let expect = TxnExpect { realm_id: fixture_realm_id(), host: &host, now: NOW, restore_epoch };
        let cookie = if wrapped {
            nbm_front::fuzz_api::txn_wrap(mac_key(), purpose, rest)
        } else {
            // The cookie reader hands `open` a `&str`.
            let Ok(s) = std::str::from_utf8(rest) else { return };
            s.to_owned()
        };
        let opened = timed(|| mac_key().open(purpose, &cookie, &expect));
        match opened {
            Some(p) => {
                assert_eq!(p.purpose, purpose);
                assert_eq!(&p.realm_id, fixture_realm_id());
                assert_eq!(p.host, Host::clone(&host));
                assert!(NOW < p.expires_at, "expired payload opened");
                if let Some(epoch) = restore_epoch {
                    assert!(p.created_at >= epoch, "pre-restore payload opened");
                }
            }
            None => assert!(
                !(wrapped && expect_some()),
                "txn_wrap_round_trips: a wrapped seed did not open; txn_wrap no longer mirrors open"
            ),
        }
    }
);

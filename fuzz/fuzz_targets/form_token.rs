#![no_main]
//! Form tokens (spec §18.3, cookies). Byte 0 picks the purpose; the rest is
//! `<bound cookie> 0x00 <token>`. Raw: the token is verified as sent. Issued: a token issued at
//! `now` (the token's first 8 bytes, little-endian) verifies at `now`, never at `now + 601`.
//! Raw mode is a no-panic check only: with a random key a fuzzer can't forge the MAC, so its
//! "verified implies a decimal expiry" assertion can't fire; the issued mode carries the
//! properties.
use libfuzzer_sys::fuzz_target;
use nbm_front::cookies::{BoundCookie, FormPurpose, FormToken};
use nbm_fuzz::{fixture_realm, fixture_realm_id, mac_key, split2, timed};

const NOW: i64 = 1_800_000_000;

fuzz_target!(
    init: {
        fixture_realm();
        mac_key();
    },
    |data: &[u8]| {
        let Some((&p, rest)) = data.split_first() else { return };
        let purpose = FormPurpose::ALL[usize::from(p) % FormPurpose::ALL.len()];
        let (bound, token) = split2(rest);
        // Both come from request text: the cookie header and a form field.
        let Ok(bound) = std::str::from_utf8(bound) else { return };
        let Ok(bound) = BoundCookie::new(bound) else { return };
        let realm = fixture_realm_id();
        let k = mac_key();
        timed(|| {
            if let Ok(t) = std::str::from_utf8(token) {
                if FormToken::verify(k, purpose, realm, bound, t, NOW) {
                    let expiry = t.split_once('.').map_or("", |(e, _)| e);
                    assert!(
                        !expiry.is_empty() && expiry.bytes().all(|b| b.is_ascii_digit()),
                        "a token with expiry {expiry:?} verified"
                    );
                }
            }
            let mut b = [0u8; 8];
            for (d, s) in b.iter_mut().zip(token) {
                *d = *s;
            }
            let now = i64::from_le_bytes(b);
            let t = FormToken::issue(k, purpose, realm, bound, now);
            let exp = now.saturating_add(600);
            // A negative expiry isn't plain decimal, so it never verifies.
            let live = exp >= 0 && now < exp;
            assert_eq!(FormToken::verify(k, purpose, realm, bound, &t, now), live, "issued at {now}");
            assert!(
                !FormToken::verify(k, purpose, realm, bound, &t, now.saturating_add(601)),
                "issued at {now} still verifies 601 s later"
            );
        });
    }
);

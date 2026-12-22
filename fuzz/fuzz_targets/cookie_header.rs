#![no_main]
//! Cookie and `Origin` header reading (spec §18.3, cookies): the input is up to 16 header
//! values separated by `0x00`, read as `Cookie` and as `Origin`.
use axum::http::header::{COOKIE, ORIGIN};
use axum::http::HeaderMap;
use libfuzzer_sys::fuzz_target;
use nbm_front::cookies::{self, TxnPurpose};
use nbm_front::gate::cookie as gate_cookie;
use nbm_front::session::cookie::{pre_value, session_name, well_formed, PRE};
use nbm_fuzz::{fixture_realm, headers, timed, FIXTURE_HOST};

/// Whether `v` occurs in one of the request's `Cookie` values.
fn from_a_header(h: &HeaderMap, v: &str) -> bool {
    h.get_all(COOKIE)
        .iter()
        .any(|hv| hv.to_str().is_ok_and(|s| s.contains(v)))
}

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        let cfg = fixture_realm();
        let slug = &cfg.realm.slug;
        let names = [
            session_name(slug),
            PRE.to_owned(),
            gate_cookie::GATE.to_owned(),
            gate_cookie::TXN.to_owned(),
            TxnPurpose::Authz.cookie_name(slug),
        ];
        let h = headers(COOKIE, data);
        let o = headers(ORIGIN, data);
        timed(|| {
            for n in &names {
                if let Some(v) = cookies::cookie(&h, n) {
                    assert!(from_a_header(&h, v), "{n}={v:?} is in no header");
                    assert!(!well_formed(v) || v.len() == 43, "well-formed {v:?}");
                }
            }
            if let Some(v) = pre_value(&h) {
                assert!(well_formed(v) && v.len() == 43, "pre value {v:?}");
            }
            if let Some(v) = gate_cookie::read(&h) {
                assert!(well_formed(v) && v.len() == 43, "gate value {v:?}");
            }
            if cookies::origin_matches(&o, &cfg.realm.auth_host) {
                let all: Vec<_> = o.get_all(ORIGIN).iter().collect();
                assert_eq!(all.len(), 1, "origin matched with {} values", all.len());
                assert_eq!(all[0].as_bytes(), format!("https://{FIXTURE_HOST}").as_bytes());
            }
        });
    }
);

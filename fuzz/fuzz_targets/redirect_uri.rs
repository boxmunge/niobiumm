#![no_main]
//! Redirect URI parsing, exact-match registration and the gate's return path (spec §18.3).
use libfuzzer_sys::fuzz_target;
use nbm_front::gate::redirect::return_path;
use nbm_front::oidc::authorize::params;
use nbm_fuzz::{assert_complete, fixture_realm, timed};
use nbm_store::ClientKind;
use nbm_types::RedirectUri;

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        let Ok(s) = std::str::from_utf8(data) else { return };
        let cfg = fixture_realm();
        let app = cfg.clients.iter().find(|c| c.kind == ClientKind::App).map(|c| c.client_id);
        timed(|| {
            match RedirectUri::parse(s) {
                Ok(u) => {
                    assert_eq!(u.as_str(), s);
                    assert!(RedirectUri::parse(u.as_str()).is_ok(), "does not re-parse: {s:?}");
                }
                Err(e) => assert_complete(&e),
            }
            if let Ok((_, u)) = params::registered(cfg, app, Some(s)) {
                assert_eq!(u.as_str(), s);
            }
            let r = return_path(Some(s));
            assert!(r.starts_with('/'), "return path {r:?}");
            assert!(!r.starts_with("//") && !r.starts_with("/\\"), "return path {r:?}");
            assert!(r.len() <= 1_024, "return path of {} bytes", r.len());
            assert!(r.bytes().all(|b| (0x21..=0x7e).contains(&b)), "return path {r:?}");
        });
    }
);

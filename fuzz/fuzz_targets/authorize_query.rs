#![no_main]
//! The authorize query parser (spec §18.3): any query either refuses or yields a request whose
//! redirect URI is byte-equal to one the client registered.
use libfuzzer_sys::fuzz_target;
use nbm_front::oidc::authorize::params;
use nbm_fuzz::{fixture_realm, timed};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        // axum hands the handler a `&str` query, so non-UTF-8 never reaches it.
        let Ok(q) = std::str::from_utf8(data) else { return };
        let cfg = fixture_realm();
        timed(|| {
            if let Ok(req) = params::parse(q, cfg) {
                let client = cfg.clients.iter().find(|c| c.client_id == req.client);
                let client = client.unwrap_or_else(|| panic!("parse returned an unknown client"));
                assert!(
                    client.redirect_uris.iter().any(|u| u.as_str() == req.redirect_uri.as_str()),
                    "redirect URI {} is not registered",
                    req.redirect_uri.as_str()
                );
            }
        });
    }
);

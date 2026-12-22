#![no_main]
//! The token endpoint's form parser and client authentication (spec §18.3, token form and
//! Basic): input is `<Authorization value> 0x00 <body>`.
use axum::http::header::AUTHORIZATION;
use libfuzzer_sys::fuzz_target;
use nbm_front::oidc::token::client_auth;
use nbm_fuzz::{fixture_realm, headers, split2, timed};

const FIELDS: [&str; 8] = [
    "grant_type",
    "code",
    "redirect_uri",
    "code_verifier",
    "refresh_token",
    "scope",
    "client_id",
    "client_secret",
];

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        let (auth, body) = split2(data);
        // One Authorization header at most; an invalid header value never reaches the app.
        let h = headers(AUTHORIZATION, auth);
        timed(|| {
            let Ok(form) = nbm_front::fuzz_api::token_form(body) else { return };
            for f in FIELDS {
                assert_ne!(form.get(f), Some(""), "{f} read back empty");
            }
            if let Ok(p) = client_auth::presented(&h, &form) {
                assert!(!p.secret.is_empty(), "presented an empty secret");
            }
        });
    }
);

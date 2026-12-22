#![no_main]
//! The end-session parameter parser: decoded pairs either refuse or give parameters whose
//! post-logout URI, when matched, is byte-equal to a registered one.
use libfuzzer_sys::fuzz_target;
use nbm_front::oidc::end_session;
use nbm_fuzz::{fixture_realm, timed};

fuzz_target!(
    init: {
        fixture_realm();
    },
    |data: &[u8]| {
        let cfg = fixture_realm();
        timed(|| {
            // As `pairs_of` decodes a query or form body.
            let pairs: Vec<(String, String)> = form_urlencoded::parse(data).into_owned().collect();
            let Ok(p) = end_session::parse(&pairs) else { return };
            let (Some(client), Some(uri)) = (p.client_id, p.post_logout.as_deref()) else {
                return;
            };
            if let Some(u) = end_session::registered_logout(cfg, &client, uri) {
                assert_eq!(u.as_str(), uri);
                assert!(cfg
                    .clients
                    .iter()
                    .any(|c| c.post_logout_redirect_uris.iter().any(|r| r.as_str() == uri)));
            }
        });
    }
);

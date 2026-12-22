//! The gate sign-in redirect (contract §5.2; R33 and R15 gate halves).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::*;
use crate::cookies::TxnExpect;
use crate::gate::check::Nav;
use crate::gate::fixture::{Gated, GATE_CLIENT, SITE, URI};
use axum::http::StatusCode;
use nbm_types::{Clock, Host};

#[tokio::test]
async fn row6_redirect_shape_and_writes_nothing() {
    let g = Gated::new().await;
    let before = g.snapshot();
    let got = g.check(SITE, "web", None, Nav::Navigation).await;
    assert_eq!(got.0, StatusCode::FOUND, "{}", got.2);
    assert!(got.2.is_empty());
    let loc = got.1["location"].to_str().unwrap();
    let (base, query) = loc.split_once('?').unwrap();
    assert_eq!(base, "https://auth.example.com/r/shop/authorize");
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let names: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        [
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "nonce",
            "code_challenge",
            "code_challenge_method"
        ]
    );
    let get = |k: &str| pairs.iter().find(|(n, _)| n == k).unwrap().1.clone();
    assert_eq!(get("response_type"), "code");
    assert_eq!(get("client_id"), GATE_CLIENT);
    assert_eq!(
        get("redirect_uri"),
        "https://site.example.com/__boxmunge/gate/callback"
    );
    assert_eq!(get("scope"), "openid");
    assert_eq!(get("code_challenge_method"), "S256");
    for k in ["state", "nonce"] {
        assert_eq!(get(k).len(), 22, "{k}");
    }

    // The transaction cookie: exact attributes, and it opens for the protected host.
    let cookies: Vec<&str> = got
        .1
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies.len(), 1, "{cookies:?}");
    let value = cookies[0]
        .strip_prefix("__Host-bm-gate-txn=")
        .unwrap()
        .strip_suffix("; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600")
        .unwrap();
    let f = &g.s.front;
    let host = Host::parse(SITE).unwrap();
    let payload = f
        .state
        .mac()
        .open(
            TxnPurpose::GateTxn,
            value,
            &TxnExpect {
                realm_id: &f.env.id,
                host: &host,
                now: f.clock.now(),
                restore_epoch: None,
            },
        )
        .expect("the txn opens for the protected host");
    assert_eq!(payload.expires_at, f.clock.now() + 600);
    let txn = GateTxn::from_data(&payload.data).unwrap();
    assert_eq!(txn.route.as_str(), "web");
    assert_eq!(txn.ret, URI);
    assert_eq!(txn.state, get("state"));
    assert_eq!(txn.nonce, get("nonce"));
    assert_eq!(txn.verifier.len(), 43);
    assert_eq!(
        get("code_challenge"),
        URL_SAFE_NO_PAD.encode(Sha256::digest(txn.verifier.as_bytes()))
    );
    let dbg = format!("{txn:?}");
    for secret in [&txn.verifier, &txn.state, &txn.nonce] {
        assert!(!dbg.contains(secret.as_str()), "{dbg}");
    }

    assert_eq!(g.snapshot(), before, "the redirect writes nothing");
    // A second navigation draws fresh values.
    let again = g.check(SITE, "web", None, Nav::Navigation).await;
    assert_ne!(again.1["location"], got.1["location"]);
}

#[test]
fn gate_txn_data_round_trips_and_refuses_extras() {
    let t = GateTxn {
        route: nbm_types::RouteId::parse("web").unwrap(),
        ret: "/a?b=c".into(),
        verifier: "v".repeat(43),
        state: "s".repeat(22),
        nonce: "n".repeat(22),
    };
    let back = GateTxn::from_data(&t.to_data()).unwrap();
    assert_eq!(
        (back.route, back.ret, back.verifier, back.state, back.nonce),
        (
            t.route.clone(),
            t.ret.clone(),
            t.verifier.clone(),
            t.state.clone(),
            t.nonce.clone()
        )
    );
    let mut extra = t.to_data();
    extra["x"] = serde_json::json!(1);
    assert!(GateTxn::from_data(&extra).is_none());
    let mut bad = t.to_data();
    bad["r"] = serde_json::json!("Not A Route");
    assert!(GateTxn::from_data(&bad).is_none());
}

#[test]
fn return_path_rules() {
    for evil in [
        "//evil.example",
        "/\\evil.example",
        "/\t/evil.example",
        "/\n/evil.example",
        "https:evil.example",
        "https://evil.example/",
        "\\\\evil.example",
        "evil.example",
        "/caf\u{e9}",
        "/a b",
        "",
    ] {
        assert_eq!(return_path(Some(evil)), "/", "{evil:?}");
    }
    assert_eq!(return_path(None), "/");
    assert_eq!(return_path(Some("/")), "/");
    assert_eq!(return_path(Some("/a?b=c")), "/a?b=c");
    assert_eq!(return_path(Some("/a/b#c")), "/a/b#c");
    let long = format!("/{}", "x".repeat(1_999));
    let kept = return_path(Some(&long));
    assert_eq!(kept.len(), 1_024);
    assert_eq!(kept.as_bytes(), &long.as_bytes()[..1_024]);
}

//! The check ignores what a client might smuggle in: identity-style
//! request headers never authenticate or reach the answer, and a repeated gate cookie is
//! row 6, never `200`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use crate::gate::fixture::{forwarded, Gated, Got, SITE, URI};
use axum::http::StatusCode;

const IDENTITY: [(&str, &str); 6] = [
    ("remote-user", "admin"),
    ("x-forwarded-user", "admin"),
    ("x-boxmunge-user", "admin"),
    ("x-boxmunge-roles", "ops"),
    ("x-auth-request-email", "admin@example.com"),
    ("authorization", "Bearer forged"),
];

async fn check_with(g: &Gated, mode: &str, extra: &[(&str, &str)]) -> Got {
    let mut h = forwarded(SITE, "GET", URI);
    h.push(("sec-fetch-mode".into(), mode.into()));
    h.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    g.raw("GET", "/gate/check?route=web", &h).await
}

fn no_identity_out(got: &Got) {
    for (name, _) in IDENTITY {
        assert!(got.1.get(name).is_none(), "{name} echoed");
    }
}

#[tokio::test]
async fn client_identity_headers_are_ignored() {
    let g = Gated::new().await;
    // Without a gate cookie the headers sign nobody in.
    let got = check_with(&g, "navigate", &IDENTITY).await;
    assert_eq!(got.0, StatusCode::FOUND, "{}", got.2);
    no_identity_out(&got);
    let got = check_with(&g, "cors", &IDENTITY).await;
    assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{}", got.2);
    no_identity_out(&got);
    // With one, the answer is the bare 200 and carries none of them, nor grants `ops`.
    let c = g.seed_gate(SITE).await;
    let cookie = format!("__Host-bm-gate={c}");
    let mut extra = IDENTITY.to_vec();
    extra.push(("cookie", &cookie));
    let got = check_with(&g, "navigate", &extra).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.2);
    assert!(got.2.is_empty());
    no_identity_out(&got);
    let mut h = forwarded(SITE, "GET", URI);
    h.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    let got = g.raw("GET", "/gate/check?route=ops", &h).await;
    assert_eq!(got.0, StatusCode::FORBIDDEN, "{}", got.2);
}

#[tokio::test]
async fn duplicate_gate_cookie_is_row6() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let other = g.seed_gate(SITE).await;
    let one = format!("__Host-bm-gate={c}; __Host-bm-gate={c}");
    let two = format!("__Host-bm-gate={c}; __Host-bm-gate={other}");
    let single = format!("__Host-bm-gate={c}");
    for (what, headers) in [
        ("same value twice", vec![("cookie", one.as_str())]),
        ("two values", vec![("cookie", two.as_str())]),
        (
            "two headers",
            vec![("cookie", single.as_str()), ("cookie", single.as_str())],
        ),
    ] {
        let got = check_with(&g, "navigate", &headers).await;
        assert_eq!(got.0, StatusCode::FOUND, "{what}: {}", got.2);
        let got = check_with(&g, "cors", &headers).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{what}: {}", got.2);
    }
    assert_eq!(g.gate_rows(), 2, "row 6 writes nothing");
    let got = check_with(&g, "cors", &[("cookie", &single)]).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.2);
}

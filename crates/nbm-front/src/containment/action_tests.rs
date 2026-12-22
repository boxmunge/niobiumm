#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::http::router::build;
use crate::http::test_env::{body, proxied, Env, AUTH};
use axum::body::Body;
use tower::ServiceExt;

const R: &str = "rlm_01jf0000000000000000000001";

#[test]
fn every_action_name_round_trips() {
    for a in Action::ALL {
        assert_eq!(Action::from_name(a.name()), Some(a));
    }
    assert_eq!(Action::ALL.len(), 17);
    assert_eq!(Action::from_name("rm-rf"), None);
}

#[test]
fn query_takes_exactly_the_needed_ids() {
    assert!(Action::ReadKeys.parse_query("").is_ok());
    assert!(Action::ReadKeys.parse_query(&format!("realm={R}")).is_err());
    assert!(Action::PlantView.parse_query("").is_err());
    let p = Action::PlantView
        .parse_query(&format!("realm={R}"))
        .unwrap();
    assert_eq!(p.realm.unwrap().to_string(), R);
    assert!(Action::PlantView
        .parse_query(&format!("realm={R}&target={R}"))
        .is_err());
    assert!(Action::SymlinkStore
        .parse_query(&format!("realm={R}"))
        .is_err());
    assert!(Action::SymlinkStore
        .parse_query(&format!("realm={R}&target={R}"))
        .is_ok());
}

/// Every file and directory under the root, so a test can see that nothing was created.
fn tree(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p.clone());
            }
            out.push(p);
        }
    }
    out.sort();
    out
}

async fn post(env: &Env, uri: &str) -> (StatusCode, String) {
    let (state, _) = env.state();
    let r = build(state)
        .oneshot(proxied("POST", uri, AUTH).body(Body::empty()).unwrap())
        .await
        .unwrap();
    (r.status(), body(r).await)
}

#[tokio::test]
async fn unknown_action_is_404() {
    let env = Env::new();
    let before = tree(env.paths.root());
    let (status, text) = post(&env, "/__containment/rm-rf").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    assert!(
        text.contains("data-page=\"error\""),
        "the router's own 404 page: {text}"
    );
    let (status, _) = post(&env, "/__containment/..%2F..%2Fetc").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(tree(env.paths.root()), before);
}

#[tokio::test]
async fn malformed_realm_is_400() {
    let env = Env::new();
    let before = tree(env.paths.root());
    for (q, field) in [
        ("realm=../../etc".to_owned(), "realm"),
        ("realm=rlm_01JF0000000000000000000001".to_owned(), "realm"),
        (format!("realm={R}&realm={R}"), "realm"),
        (format!("realm={R}&target={R}"), "target"),
        (format!("realm={R}&x=1"), "query"),
        (String::new(), "query"),
    ] {
        let (status, text) = post(&env, &format!("/__containment/plant-view?{q}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{q}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["error"]["field"], field, "{q}: {text}");
        assert!(v["error"]["fix"].is_string(), "{q}: {text}");
    }
    assert_eq!(tree(env.paths.root()), before);
}

#[tokio::test]
async fn executed_action_answers_200_with_the_outcome() {
    let env = Env::new();
    let (status, text) = post(&env, "/__containment/write-journal").await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["action"], "write-journal");
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["errno"], 2, "the temp root has no journal directory: {v}");
}

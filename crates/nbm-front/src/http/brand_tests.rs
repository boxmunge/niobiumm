#![allow(clippy::unwrap_used)]
use crate::http::router::build;
use crate::http::state::AppState;
use crate::http::test_env::{body, req, Env, AUTH};
use crate::log::Captured;
use axum::http::StatusCode;
use axum::response::Response;
use nbm_store::assets::path as asset_path;
use nbm_store::write_config;
use nbm_types::{Brand, Sha256Hex};
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use tower::ServiceExt;

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];
const SVG: &[u8] = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

fn a() -> String {
    "a".repeat(64)
}

fn b() -> String {
    "b".repeat(64)
}

fn hash(s: &str) -> Sha256Hex {
    Sha256Hex::parse(s).unwrap()
}

/// An env whose brand names a PNG (`a…`) and an SVG (`b…`) as logo and favicon.
fn env() -> Env {
    let mut env = Env::new();
    env.config.realm.brand = Brand::from_value(
        &json!({"font": "system-serif",
                "logo": {"sha256": a(), "alt": "Shop"},
                "favicon": {"sha256": b()}}),
        "/realm/brand",
    )
    .unwrap();
    write_config(&env.paths.config_dir(), &env.config).unwrap();
    env.write_registry(&env.config.clone());
    env
}

fn file(env: &Env, name: &str) -> PathBuf {
    asset_path(&env.paths.config_dir(), &env.id, &hash(name))
}

fn put(env: &Env, name: &str, bytes: &[u8]) {
    let p = file(env, name);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

async fn get(state: &AppState, uri: &str) -> Response {
    build(state.clone()).oneshot(req(uri, AUTH)).await.unwrap()
}

fn count(cap: &Captured, event: &str) -> usize {
    cap.lines().iter().filter(|l| l["event"] == event).count()
}

fn hdr(r: &Response, k: &str) -> Vec<String> {
    r.headers()
        .get_all(k)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn png_served_with_contract_headers() {
    let env = env();
    put(&env, &a(), PNG);
    let (state, cap) = env.state();
    let r = get(&state, &format!("/r/shop/brand/{}", a())).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "content-type"), ["image/png"]);
    assert_eq!(
        hdr(&r, "cache-control"),
        ["public, max-age=31536000, immutable"]
    );
    assert_eq!(hdr(&r, "x-content-type-options"), ["nosniff"]);
    assert_eq!(hdr(&r, "content-security-policy"), [CSP]);
    let bytes = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
    assert_eq!(bytes.as_ref(), PNG);
    assert_eq!(count(&cap, "request_rejected"), 0);
}

#[tokio::test]
async fn svg_served_with_sandbox_csp() {
    let env = env();
    put(&env, &b(), SVG);
    let (state, _) = env.state();
    let r = get(&state, &format!("/r/shop/brand/{}", b())).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(hdr(&r, "content-type"), ["image/svg+xml"]);
    assert_eq!(hdr(&r, "content-security-policy"), [CSP]);
    assert_eq!(hdr(&r, "x-content-type-options"), ["nosniff"]);
}

#[tokio::test]
async fn brand_route_rejects_non_hex_before_lookup() {
    let env = env();
    put(&env, &a(), PNG);
    let upper = a().to_uppercase();
    fs::write(file(&env, &a()).with_file_name(&upper), PNG).unwrap();
    let (state, cap) = env.state();
    let encoded = format!("%61{}", "a".repeat(63));
    let cases = [
        upper,
        "a".repeat(63),
        "a".repeat(65),
        encoded,
        "..%2f..%2fconfig".to_owned(),
        String::new(),
    ];
    for seg in cases {
        let r = get(&state, &format!("/r/shop/brand/{seg}")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{seg}");
        assert!(body(r).await.contains("data-page=\"error\""), "{seg}");
    }
    assert_eq!(state.brand_reads(), 0);
    assert_eq!(count(&cap, "request_rejected"), 0);
}

#[tokio::test]
async fn unreferenced_hash_404() {
    let env = env();
    let c = "c".repeat(64);
    put(&env, &c, PNG);
    let (state, _) = env.state();
    let r = get(&state, &format!("/r/shop/brand/{c}")).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(body(r).await.contains("data-page=\"error\""));
    assert_eq!(state.brand_reads(), 0);
}

#[tokio::test]
async fn named_but_missing_image_404_logged_once() {
    let env = env();
    let (state, cap) = env.state();
    for _ in 0..20 {
        let r = get(&state, &format!("/r/shop/brand/{}", a())).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }
    assert_eq!(count(&cap, "brand_asset_missing"), 1);
    let line = cap
        .lines()
        .into_iter()
        .find(|l| l["event"] == "brand_asset_missing")
        .unwrap();
    assert_eq!(line["level"], "warn");
    assert!(line["msg"].as_str().unwrap().contains("asset.put"));
}

#[tokio::test]
async fn bad_image_file_500_logged() {
    let env = env();
    put(&env, &a(), &vec![0x89; 65_537]);
    put(&env, &b(), b"hello");
    let (state, cap) = env.state();
    for h in [a(), b()] {
        let r = get(&state, &format!("/r/shop/brand/{h}")).await;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body(r).await.contains("data-page=\"error\""));
    }
    assert_eq!(count(&cap, "brand_asset_invalid"), 2);
    let line = cap
        .lines()
        .into_iter()
        .find(|l| l["event"] == "brand_asset_invalid")
        .unwrap();
    assert_eq!(line["level"], "error");
}

#[tokio::test]
async fn symlinked_image_500() {
    let env = env();
    put(&env, &b(), PNG);
    let target = file(&env, &b());
    fs::remove_file(file(&env, &a())).ok();
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    symlink(&target, file(&env, &a())).unwrap();
    let (state, cap) = env.state();
    let r = get(&state, &format!("/r/shop/brand/{}", a())).await;
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(count(&cap, "brand_asset_invalid"), 1);
}

#[tokio::test]
async fn brand_route_needs_realm_host() {
    let env = env();
    put(&env, &a(), PNG);
    let (state, _) = env.state();
    let r = build(state)
        .oneshot(req(&format!("/r/shop/brand/{}", a()), "other.example.com"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[cfg(unix)]
#[tokio::test]
async fn fifo_image_500_without_hanging() {
    let env = env();
    let p = file(&env, &a());
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    // `mkfifo` the tool: this crate forbids unsafe code.
    assert!(std::process::Command::new("mkfifo")
        .arg(&p)
        .status()
        .unwrap()
        .success());
    let (state, cap) = env.state();
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        get(&state, &format!("/r/shop/brand/{}", a())),
    )
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(count(&cap, "brand_asset_invalid"), 1);
}

#[tokio::test]
async fn missing_and_invalid_logs_do_not_suppress_each_other() {
    let env = env();
    put(&env, &b(), b"hello");
    let (state, cap) = env.state();
    get(&state, &format!("/r/shop/brand/{}", a())).await;
    get(&state, &format!("/r/shop/brand/{}", b())).await;
    assert_eq!(count(&cap, "brand_asset_missing"), 1);
    assert_eq!(count(&cap, "brand_asset_invalid"), 1);
}

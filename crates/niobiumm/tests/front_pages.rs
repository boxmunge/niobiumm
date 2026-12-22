#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Branded pages and the brand image route, end to end against the real binary: `acme` and
//! `other` share `auth.example.com`, each with its own gate host.
mod support;
use base64::Engine;
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::*;

const AUTH: &str = "auth.example.com";
const GATE: &str = "app.example.com";
const EVIL: &str = "</style><script>alert(1)</script>'\"&";
const ESC: &str = "&lt;/style&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#39;&quot;&amp;";
const SANDBOX_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

fn token() -> String {
    "ab".repeat(32)
}

fn up() -> Harness {
    let h = Harness::start(BIN, &[Role::Signer, Role::Admin, Role::Front]);
    for (name, host) in [("acme", GATE), ("other", "app2.example.com")] {
        let r = h.admin(
            "realm.apply",
            apply_args(name, 0, spec(name, host), Some(name)),
        );
        h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    }
    h
}

fn get(h: &Harness, path: &str, host: &str) -> Resp {
    h.send(&Req::get(path).proxied(host, &token()))
}

fn put_raw(h: &Harness, realm: &str, bytes: &[u8]) -> String {
    let data = base64::engine::general_purpose::STANDARD.encode(bytes);
    h.admin("asset.put", json!({"realm": realm, "data": data}))["sha256"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Applies `brand` to `realm` (the realm's revision is 1 after its creation).
fn apply_brand(h: &Harness, realm: &str, revision: u64, brand: Value) {
    apply_named(h, realm, revision, brand, None);
}

fn apply_named(h: &Harness, realm: &str, revision: u64, brand: Value, display_name: Option<&str>) {
    let host = if realm == "acme" {
        GATE
    } else {
        "app2.example.com"
    };
    let mut s = spec(realm, host);
    s["brand"] = brand;
    if let Some(name) = display_name {
        s["display_name"] = json!(name);
    }
    h.admin("realm.apply", apply_args(realm, revision, s, None));
}

fn style_text(body: &str) -> &str {
    let rest = body.split("<style").nth(1).expect("a style element");
    let rest = rest.split_once('>').expect("style open tag").1;
    rest.split("</style>").next().unwrap()
}

#[test]
fn r50_applied_brand_renders_escaped() {
    let h = up();
    let logo = put_asset(&h, "acme", 1);
    apply_named(
        &h,
        "acme",
        1,
        json!({
            "colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
                       "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"},
            "font": "system-mono",
            "logo": {"sha256": logo, "alt": EVIL},
            "text": {"fr": {"tab_title": EVIL}},
        }),
        Some(EVIL),
    );
    let r = get(&h, "/r/acme/x", AUTH);
    assert_eq!(r.status, 404);
    let body = r.text();
    assert!(!body.contains("<script>alert"), "{body}");
    assert!(!body.contains("</style><script"), "{body}");
    let title = body
        .split("<title>")
        .nth(1)
        .unwrap()
        .split("</title>")
        .next()
        .unwrap();
    assert!(title.ends_with(&format!(" – {ESC}")), "{title}");
    assert!(body.contains(&format!("alt=\"{ESC}\"")), "{body}");
    let css = style_text(&body);
    for want in [
        "--nbm-accent:#0b6e4f",
        "ui-monospace",
        "color-scheme:light;",
    ] {
        assert!(css.contains(want), "{want} in {css}");
    }
    for leak in ["alert", "script", "&amp;", "'\"&"] {
        assert!(!css.contains(leak), "{leak} in {css}");
    }
}

#[test]
fn r51_brand_route_serves_only_named_images() {
    let h = up();
    let logo = put_asset(&h, "acme", 1);
    let theirs = put_asset(&h, "other", 2);
    // acme holds the same file on disk without naming it, so only the brand check refuses it.
    assert_eq!(put_raw(&h, "acme", &png(2)), theirs);
    apply_brand(&h, "other", 1, json!({"logo": {"sha256": theirs}}));
    let spec_with = |logo: Option<&str>| match logo {
        Some(l) => json!({"logo": {"sha256": l}}),
        None => json!({}),
    };
    apply_brand(&h, "acme", 1, spec_with(Some(&logo)));
    let unreferenced = put_asset(&h, "acme", 3);

    let r = get(&h, &format!("/r/acme/brand/{logo}"), AUTH);
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("image/png"));
    assert_eq!(
        r.header("cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(r.header("content-security-policy"), Some(SANDBOX_CSP));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.body, png(1));

    let control = get(&h, &format!("/r/other/brand/{theirs}"), AUTH);
    assert_eq!(control.status, 200, "the other realm names it");
    assert_eq!(control.body, png(2));

    for path in [
        format!("/r/acme/brand/{theirs}"),
        format!("/r/acme/brand/{unreferenced}"),
        "/r/acme/brand/XYZ".to_owned(),
        format!("/r/acme/brand/{}", logo.to_uppercase()),
    ] {
        assert_eq!(get(&h, &path, AUTH).status, 404, "{path}");
    }

    apply_brand(&h, "acme", 2, spec_with(None));
    assert_eq!(get(&h, &format!("/r/acme/brand/{logo}"), AUTH).status, 404);
}

#[test]
fn svg_served_with_sandbox_csp() {
    let h = up();
    let svg = put_raw(
        &h,
        "acme",
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
    );
    apply_brand(&h, "acme", 1, json!({"favicon": {"sha256": svg}}));
    let page = get(&h, "/r/acme/x", AUTH).text();
    assert!(
        page.contains(&format!("<link rel=\"icon\" href=\"/r/acme/brand/{svg}\"")),
        "{page}"
    );
    let r = get(&h, &format!("/r/acme/brand/{svg}"), AUTH);
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-type"), Some("image/svg+xml"));
    assert_eq!(r.header("content-security-policy"), Some(SANDBOX_CSP));
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
}

#[test]
fn gate_page_logo_absolute() {
    let h = up();
    let logo = put_asset(&h, "acme", 1);
    apply_brand(&h, "acme", 1, json!({"logo": {"sha256": logo}}));
    let r = get(&h, "/__boxmunge/gate/x", GATE);
    assert_eq!(r.status, 404);
    let body = r.text();
    assert!(body.contains("data-page=\"error\""), "{body}");
    assert!(
        body.contains(&format!("src=\"https://{AUTH}/r/acme/brand/{logo}\"")),
        "{body}"
    );
    let csp = r.header("content-security-policy").expect("csp");
    assert!(
        csp.contains(&format!("img-src 'self' data: https://{AUTH};")),
        "{csp}"
    );
}

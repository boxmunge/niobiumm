#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The brand in `realm.apply` (contract §6.21) and `asset.put` with its cleanup (§6.22).
mod common;
use common::apply::*;
use serde_json::{json, Value};

fn base() -> Value {
    json!({"auth_host": "auth.example.com", "display_name": "Shop"})
}

fn with_brand(brand: Value) -> Value {
    let mut s = base();
    s["brand"] = brand;
    s
}

#[tokio::test]
async fn brand_apply_and_status_roundtrip() {
    let l = live().await;
    l.create_shop().await;
    let logo = l.put("shop", &png(1)).await;
    let brand = json!({
        "colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
                   "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"},
        "font": "system-serif", "radius": "small",
        "logo": {"sha256": logo, "alt": "Shop"},
        "text": {"en": {"sign_in_heading": "Sign in to Shop"}}
    });
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 1, with_brand(brand.clone()), None))
            .await,
    );
    assert_eq!(r["revision"], 2);
    assert_eq!(
        r["diff"]["realm"]["brand"]["changed"],
        json!(["colors", "font", "radius", "logo", "text"])
    );
    assert_eq!(r["warnings"], json!([]));
    let s = l.status("shop").await;
    assert_eq!(s["brand"], brand);
    assert_eq!(s["brand_assets_missing"], json!([]));
    // Applying the same brand again changes nothing.
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, with_brand(brand), None)).await,
    );
    assert_eq!(
        (r["revision"].clone(), r["diff"]["realm"].clone()),
        (json!(2), json!({}))
    );
}

#[tokio::test]
async fn brand_unknown_asset_refused_conflict() {
    let l = live().await;
    l.create_shop().await;
    let brand = json!({"favicon": {"sha256": "ab".repeat(32)}});
    let r = l.apply(args("shop", 1, with_brand(brand), None)).await;
    let (code, field) = refused(&r);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/brand/favicon/sha256"))
    );
    assert!(r["error"]["fix"].as_str().unwrap().contains("asset.put"));
}

#[tokio::test]
async fn kept_brand_with_missing_assets_does_not_block_mint_for_apply() {
    let l = live().await;
    let created = l.create_shop().await;
    let realm_id = created["realm_id"].as_str().unwrap();
    let logo = l.put("shop", &png(1)).await;
    ok(
        "realm.apply",
        &l.apply(args(
            "shop",
            1,
            with_brand(json!({"logo": {"sha256": logo}})),
            None,
        ))
        .await,
    );
    std::fs::remove_file(l.asset_dir(realm_id).join(&logo)).unwrap();
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, base(), Some("shop"))).await,
    );
    assert!(r["secret"]["client_secret"].is_string());
    assert_eq!(
        l.status("shop").await["brand_assets_missing"],
        json!([logo])
    );
}

#[tokio::test]
async fn create_with_brand_naming_images_refused() {
    let l = live().await;
    let mut spec = shop_spec();
    spec["brand"] = json!({"logo": {"sha256": "cd".repeat(32)}});
    let (code, field) = refused(&l.apply(args("shop", 0, spec, Some("shop"))).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/spec/brand/logo/sha256"))
    );
    // asset.put needs a ready realm, so an unknown one is refused.
    let r = l
        .admin
        .call("asset.put", json!({"realm": "shop", "data": b64(&png(1))}))
        .await;
    assert_eq!(refused(&r).0, "realm_not_found");
}

#[tokio::test]
async fn brand_empty_object_resets_to_builtin() {
    let l = live().await;
    l.create_shop().await;
    ok(
        "realm.apply",
        &l.apply(args(
            "shop",
            1,
            with_brand(json!({"font": "system-mono"})),
            None,
        ))
        .await,
    );
    // Omitting the brand keeps it.
    let r = ok("realm.apply", &l.apply(args("shop", 2, base(), None)).await);
    assert_eq!(r["revision"], 2);
    assert_eq!(
        l.status("shop").await["brand"],
        json!({"font": "system-mono"})
    );
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 2, with_brand(json!({})), None)).await,
    );
    assert_eq!(r["revision"], 3);
    assert_eq!(r["diff"]["realm"]["brand"]["changed"], json!(["font"]));
    assert_eq!(l.status("shop").await["brand"], json!({}));
}

#[tokio::test]
async fn apply_gc_removes_unnamed_assets_and_counts() {
    let l = live().await;
    let created = l.create_shop().await;
    let realm_id = created["realm_id"].as_str().unwrap();
    let keep = l.put("shop", &png(1)).await;
    let drop1 = l.put("shop", &png(2)).await;
    let drop2 = l.put("shop", &png(3)).await;
    let r = ok(
        "realm.apply",
        &l.apply(args(
            "shop",
            1,
            with_brand(json!({"logo": {"sha256": keep}})),
            None,
        ))
        .await,
    );
    assert_eq!(r["assets_removed"], 2);
    let dir = l.asset_dir(realm_id);
    assert!(dir.join(&keep).exists() && !dir.join(&drop1).exists() && !dir.join(&drop2).exists());
    let audit = l.audit(realm_id);
    let (_, details) = audit
        .iter()
        .rev()
        .find(|(e, _)| e == "realm.applied")
        .unwrap();
    let mut removed: Vec<_> = details["assets_removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    removed.sort();
    let mut want = vec![drop1, drop2];
    want.sort();
    assert_eq!(removed, want);
    // A no-change apply still cleans up, and doesn't bump the revision.
    l.put("shop", &png(4)).await;
    let r = ok("realm.apply", &l.apply(args("shop", 2, base(), None)).await);
    assert_eq!(
        (r["assets_removed"].clone(), r["revision"].clone()),
        (json!(1), json!(2))
    );
}

#[tokio::test]
async fn apply_gc_failure_logged_apply_stands() {
    let l = live().await;
    let created = l.create_shop().await;
    let realm_id = created["realm_id"].as_str().unwrap();
    l.put("shop", &png(1)).await;
    std::fs::write(l.asset_dir(realm_id).join("stray-file"), b"x").unwrap();
    let mut spec = base();
    spec["display_name"] = json!("Shop 2");
    let r = ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    assert_eq!(
        (r["revision"].clone(), r["assets_removed"].clone()),
        (json!(2), json!(1))
    );
    assert_eq!(l.status("shop").await["display_name"], "Shop 2");
    let audit = l.audit(realm_id);
    let events: Vec<_> = audit.iter().map(|(e, _)| e.as_str()).collect();
    let n = events.len();
    // The apply's record (with the planned removal) commits with the change; the failure
    // follows in its own record.
    assert_eq!(
        events[n - 2..],
        ["realm.applied", "brand.asset_cleanup_failed"]
    );
    assert_eq!(
        audit[n - 2].1["assets_removed"].as_array().unwrap().len(),
        1
    );
    let failed = &audit[n - 1].1;
    assert!(
        failed["error"].as_str().unwrap().contains("stray-file"),
        "{failed}"
    );
    assert_eq!(failed["removed"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn low_contrast_warning_not_refusal() {
    let l = live().await;
    l.create_shop().await;
    let brand = json!({"colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
        "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#dddddd"}});
    let r = ok(
        "realm.apply",
        &l.apply(args("shop", 1, with_brand(brand), None)).await,
    );
    assert_eq!(r["revision"], 2);
    let w = r["warnings"].as_array().unwrap();
    assert!(
        w.iter()
            .any(|x| x["code"] == "low_contrast" && x["field"] == "/spec/brand/colors/muted_text"),
        "{w:?}"
    );
}

#[tokio::test]
async fn asset_put_types_and_cap() {
    let l = live().await;
    let created = l.create_shop().await;
    let realm_id = created["realm_id"].as_str().unwrap();
    let put = |bytes: Vec<u8>| {
        let admin = &l.admin;
        async move {
            admin
                .call("asset.put", json!({"realm": "shop", "data": b64(&bytes)}))
                .await
        }
    };
    let cases: [(Vec<u8>, &str); 4] = [
        (png(0), "image/png"),
        (vec![0xFF, 0xD8, 0xFF, 0xE0, 1], "image/jpeg"),
        (b"RIFF\x10\x00\x00\x00WEBPVP8 ".to_vec(), "image/webp"),
        (
            b"<?xml version=\"1.0\"?><!-- c --><svg xmlns=\"http://www.w3.org/2000/svg\"/>"
                .to_vec(),
            "image/svg+xml",
        ),
    ];
    for (bytes, media) in cases {
        let r = ok("asset.put", &put(bytes.clone()).await);
        assert_eq!(
            (r["media_type"].as_str(), r["stored"].clone()),
            (Some(media), json!(true))
        );
        assert_eq!(r["bytes"], bytes.len());
    }
    let r = ok("asset.put", &put(png(0)).await);
    assert_eq!(r["stored"], false);
    let (code, field) = refused(&put(b"GIF89a....".to_vec()).await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("invalid_value", Some("/args/data"))
    );
    let mut big = png(0);
    big.resize(65_537, 0);
    assert_eq!(refused(&put(big).await).0, "invalid_value");
    let r = l
        .admin
        .call("asset.put", json!({"realm": "shop", "data": "@@@="}))
        .await;
    assert_eq!(refused(&r).0, "invalid_value");
    for n in 1..=12 {
        ok("asset.put", &put(png(n)).await);
    }
    let r = put(png(99)).await;
    assert_eq!(refused(&r).0, "cap_exceeded");
    assert!(r["error"]["fix"].as_str().unwrap().contains("realm.apply"));
    // Idempotent at the cap.
    assert_eq!(ok("asset.put", &put(png(5)).await)["stored"], false);
    let audit = l.audit(realm_id);
    let stored: Vec<_> = audit
        .iter()
        .filter(|(e, _)| e == "brand.asset_stored")
        .collect();
    assert_eq!(stored.len(), 16);
    assert_eq!(stored[0].1["media_type"], "image/png");
    assert_eq!(stored[0].1["bytes"], 12);
    assert!(stored[0].1["sha256"].is_string());
    // Nothing about it reached the journal or the revision.
    assert_eq!(l.status("shop").await["revision"], 1);
}

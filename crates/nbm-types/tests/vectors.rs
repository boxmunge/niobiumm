//! Test vectors for nbm-types (contract §1, §6.5, §6.21).
use nbm_types::*;
use serde_json::json;

#[test]
fn ulid_roundtrip_lowercase() {
    let u = Ulid::parse("01jf0000000000000000000000").unwrap();
    assert_eq!(u.to_string(), "01jf0000000000000000000000");
}
#[test]
fn ulid_uppercase_refused() {
    assert_eq!(
        Ulid::parse("01JF0000000000000000000000").unwrap_err().code,
        ErrorCode::InvalidValue
    );
}
#[test]
fn slug_reserved_refused() {
    for s in ["platform", "boxmunge", "admin", "system"] {
        assert!(RealmSlug::parse(s).is_err());
    }
}
#[test]
fn slug_double_dash_and_trailing_dash_refused() {
    assert!(RealmSlug::parse("a--b").is_err());
    assert!(RealmSlug::parse("ab-").is_err());
}
#[test]
fn redirect_uri_r15_variants_refused() {
    for u in [
        "//evil.example",
        "\\\\evil.example",
        "https:evil.example",
        "/\\evil.example",
        "https://a.example/x//y",
        "https://a.example/%2e%2e/",
        "https://a.example/a/../b",
        "https://a.example:8443/cb",
        "https://u@a.example/cb",
        "https://a.example/cb?x=1",
        "https://a.example/cb#f",
        "https://*.example/cb",
        "https://192.0.2.1/cb",
        "http://a.example/cb",
    ] {
        assert!(RedirectUri::parse(u).is_err(), "{u}");
    }
}
#[test]
fn redirect_uri_good() {
    assert!(RedirectUri::parse("https://shop.example.com/auth/callback").is_ok());
}
#[test]
fn display_name_counted_after_nfc() {
    let decomposed = "e\u{301}".repeat(64);
    assert_eq!(
        text_rule(&decomposed, 1, 64, "/x").unwrap().chars().count(),
        64
    );
}
#[test]
fn control_char_refused() {
    assert!(text_rule("a\u{7}b", 1, 64, "/x").is_err());
}
#[test]
fn canonical_json_sorts_and_compacts() {
    assert_eq!(
        canonical_json(&json!({"b":1,"a":{"d":2,"c":3}})),
        br#"{"a":{"c":3,"d":2},"b":1}"#
    );
}

fn brand_json(accent: &str, muted: &str) -> serde_json::Value {
    json!({"colors": {"accent": accent, "accent_text": "#ffffff", "background": "#f7f5f0",
        "surface": "#ffffff", "text": "#1d1d1b", "muted_text": muted}})
}
#[test]
fn brand_uppercase_hex_refused() {
    let e = Brand::from_value(&brand_json("#0B6E4F", "#5c5c57"), "/spec/brand").unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidValue);
    assert_eq!(e.field.as_deref(), Some("/spec/brand/colors/accent"));
}
#[test]
fn brand_two_languages_refused() {
    let v = json!({"text": {"en": {"tab_title": "A"}, "fr": {"tab_title": "B"}}});
    let e = Brand::from_value(&v, "/spec/brand").unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidValue);
    assert_eq!(e.field.as_deref(), Some("/spec/brand/text"));
}
#[test]
fn contrast_warning_for_low_pair() {
    let b = Brand::from_value(&brand_json("#0b6e4f", "#9a9a9a"), "/spec/brand").unwrap();
    let w = b.contrast_warnings();
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0].code, WarningCode::LowContrast);
    assert_eq!(w[0].field, "/spec/brand/colors/muted_text");
}
#[test]
fn brand_changed_paths() {
    let old = Brand::from_value(&brand_json("#0b6e4f", "#5c5c57"), "/b").unwrap();
    let mut v = brand_json("#0b6e50", "#5c5c57");
    v["logo"] = json!({"sha256": "a".repeat(64)});
    let new = Brand::from_value(&v, "/b").unwrap();
    assert_eq!(Brand::changed_paths(&old, &new), ["colors.accent", "logo"]);
}

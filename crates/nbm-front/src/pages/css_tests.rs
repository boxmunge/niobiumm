#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::{
    brand_css, font_stack, palette_tokens, radius_value, BUILTIN_DARK, BUILTIN_LIGHT, PAGE_CSS,
};
use nbm_types::{Brand, Font, Radius};
use serde_json::{json, Value};

fn light() -> Value {
    json!({"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
           "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"})
}

fn dark() -> Value {
    json!({"accent": "#4fc39a", "accent_text": "#0b1f17", "background": "#121412",
           "surface": "#1c1f1c", "text": "#ecebe6", "muted_text": "#a7a69f"})
}

fn brand(v: &Value) -> Brand {
    Brand::from_value(v, "/b").unwrap()
}

fn css(b: &Brand) -> String {
    brand_css(b).as_str().to_string()
}

fn palette_json(t: &[&str; 6]) -> Value {
    json!({"accent": t[0], "accent_text": t[1], "background": t[2],
           "surface": t[3], "text": t[4], "muted_text": t[5]})
}

#[test]
fn builtin_look_has_light_and_dark() {
    let out = css(&Brand::default());
    assert!(out.starts_with(":root{color-scheme:light dark;--nbm-accent:#2457c5;"));
    assert!(out.contains("@media (prefers-color-scheme:dark){:root{--nbm-accent:#8fb3ff;"));
    assert!(out.contains("--nbm-font:system-ui,"));
    assert!(out.contains("--nbm-radius:8px"));
}

#[test]
fn light_only_when_no_dark_palette() {
    let out = css(&brand(&json!({"colors": light()})));
    assert!(out.contains("color-scheme:light;--nbm-accent:#0b6e4f;"));
    assert!(!out.contains("prefers-color-scheme"));
    assert!(!out.contains("light dark"));
}

#[test]
fn both_palettes_given() {
    let out = css(&brand(&json!({"colors": light(), "colors_dark": dark()})));
    assert!(out.starts_with(":root{color-scheme:light dark;--nbm-accent:#0b6e4f;--nbm-accent-text:#ffffff;--nbm-bg:#f7f5f0;--nbm-surface:#ffffff;--nbm-text:#1d1d1b;--nbm-muted:#5c5c57;"));
    assert!(out.contains("@media (prefers-color-scheme:dark){:root{--nbm-accent:#4fc39a;--nbm-accent-text:#0b1f17;--nbm-bg:#121412;--nbm-surface:#1c1f1c;--nbm-text:#ecebe6;--nbm-muted:#a7a69f}}"));
}

#[test]
fn dark_only_brand_uses_builtin_light() {
    let out = css(&brand(&json!({"colors_dark": dark()})));
    assert!(out.contains("--nbm-accent:#2457c5;"));
    assert!(out.contains("prefers-color-scheme:dark){:root{--nbm-accent:#4fc39a;"));
    assert!(out.contains("color-scheme:light dark"));
}

#[test]
fn font_and_radius_tokens() {
    let fonts = [
        (
            Font::SystemSans,
            "system-ui,-apple-system,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif",
            "system-sans",
        ),
        (
            Font::SystemSerif,
            "ui-serif,Georgia,Cambria,\"Times New Roman\",Times,serif",
            "system-serif",
        ),
        (
            Font::SystemRounded,
            "ui-rounded,\"SF Pro Rounded\",\"Arial Rounded MT\",system-ui,sans-serif",
            "system-rounded",
        ),
        (
            Font::SystemMono,
            "ui-monospace,\"Cascadia Code\",\"Source Code Pro\",Menlo,Consolas,monospace",
            "system-mono",
        ),
    ];
    let radii = [
        (Radius::None, "0", "none"),
        (Radius::Small, "4px", "small"),
        (Radius::Medium, "8px", "medium"),
        (Radius::Large, "16px", "large"),
    ];
    for (f, stack, fname) in fonts {
        assert_eq!(font_stack(f), stack);
        for (r, val, rname) in radii {
            assert_eq!(radius_value(r), val);
            let out = css(&brand(&json!({"font": fname, "radius": rname})));
            assert!(
                out.contains(&format!("--nbm-font:{stack};--nbm-radius:{val}}}")),
                "{fname} {rname}"
            );
        }
    }
}

#[test]
fn builtin_brand_has_no_contrast_warnings() {
    let b = brand(
        &json!({"colors": palette_json(&BUILTIN_LIGHT), "colors_dark": palette_json(&BUILTIN_DARK)}),
    );
    assert!(b.contrast_warnings().is_empty());
}

#[test]
fn palette_tokens_in_order() {
    let b = brand(&json!({"colors": light()}));
    let t = palette_tokens(b.colors.as_ref().unwrap());
    assert_eq!(
        t,
        ["#0b6e4f", "#ffffff", "#f7f5f0", "#ffffff", "#1d1d1b", "#5c5c57"]
    );
}

#[test]
fn css_never_contains_brand_text() {
    let x = "X</style>{}";
    let slots = json!({"tab_title": x, "sign_in_heading": x, "sign_in_intro": x,
        "invite_heading": x, "invite_intro": x, "signed_out_message": x});
    let b = brand(&json!({
        "colors": light(),
        "logo": {"sha256": "a".repeat(64), "alt": x},
        "text": {"en": slots}}));
    assert!(!css(&b).contains("X</style>"));
}

#[test]
fn logical_properties_only() {
    let lower = PAGE_CSS.to_lowercase();
    for word in ["left", "right"] {
        for (i, _) in lower.match_indices(word) {
            let before = i.checked_sub(1).map(|j| lower.as_bytes()[j]);
            let after = lower.as_bytes().get(i + word.len()).copied();
            let letter = |c: Option<u8>| c.is_some_and(|c| c.is_ascii_lowercase());
            // Passes only inside a longer word (`copyright`); a bare token and `margin-left` are refused.
            assert!(letter(before) || letter(after), "physical `{word}` at {i}");
        }
    }
}

#[test]
fn css_has_no_strings_or_urls() {
    for bad in ["\"", "'", "url(", "@import", "content:"] {
        assert!(!PAGE_CSS.contains(bad), "{bad}");
    }
}

#[test]
fn page_css_uses_tokens_for_colours() {
    assert!(!PAGE_CSS.contains('#'));
    assert!(PAGE_CSS.contains("var(--nbm-accent)"));
    assert!(PAGE_CSS.contains("max-block-size:48px"));
}

/// The light palette is also given under names no media query changes, for the admin page's
/// swatches.
#[test]
fn light_palette_kept_under_its_own_names() {
    let out = css(&brand(&json!({"colors": light(), "colors_dark": dark()})));
    let root = out.split("@media").next().unwrap();
    assert!(root.contains("--nbm-light-accent:#0b6e4f;--nbm-light-accent-text:#ffffff;--nbm-light-bg:#f7f5f0;--nbm-light-surface:#ffffff;--nbm-light-text:#1d1d1b;--nbm-light-muted:#5c5c57;--nbm-font:"), "{root}");
    let media = out.split("@media").nth(1).unwrap();
    assert!(!media.split("}}").next().unwrap().contains("--nbm-light-"));
}

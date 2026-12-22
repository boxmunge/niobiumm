//! Brand CSS: custom properties from the realm brand, followed by the fixed page stylesheet.
//!
//! Only the palettes, the font and the radius reach this module. Brand text never does, so the
//! output holds nothing a realm admin typed freely.
use super::tpl::Fragment;
use nbm_types::{Brand, Font, Palette, Radius};

pub const PAGE_CSS: &str = include_str!("../../templates/page.css");

/// The palette order: accent, accent text, background, surface, text, muted text.
pub const BUILTIN_LIGHT: [&str; 6] = [
    "#2457c5", "#ffffff", "#f6f7f9", "#ffffff", "#1a1c20", "#555b66",
];
pub const BUILTIN_DARK: [&str; 6] = [
    "#8fb3ff", "#0b1530", "#111317", "#1b1e24", "#e8eaed", "#a3a9b4",
];

const VAR_NAMES: [&str; 6] = [
    "--nbm-accent",
    "--nbm-accent-text",
    "--nbm-bg",
    "--nbm-surface",
    "--nbm-text",
    "--nbm-muted",
];

/// A palette's six colours, in the order of the custom properties.
#[must_use]
pub fn palette_tokens(p: &Palette) -> [&str; 6] {
    [
        p.accent.as_str(),
        p.accent_text.as_str(),
        p.background.as_str(),
        p.surface.as_str(),
        p.text.as_str(),
        p.muted_text.as_str(),
    ]
}

#[must_use]
pub fn font_stack(font: Font) -> &'static str {
    match font {
        Font::SystemSans => {
            "system-ui,-apple-system,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif"
        }
        Font::SystemSerif => "ui-serif,Georgia,Cambria,\"Times New Roman\",Times,serif",
        Font::SystemRounded => {
            "ui-rounded,\"SF Pro Rounded\",\"Arial Rounded MT\",system-ui,sans-serif"
        }
        Font::SystemMono => {
            "ui-monospace,\"Cascadia Code\",\"Source Code Pro\",Menlo,Consolas,monospace"
        }
    }
}

#[must_use]
pub fn radius_value(radius: Radius) -> &'static str {
    match radius {
        Radius::None => "0",
        Radius::Small => "4px",
        Radius::Medium => "8px",
        Radius::Large => "16px",
    }
}

fn vars(tokens: &[&str; 6]) -> String {
    VAR_NAMES
        .iter()
        .zip(tokens)
        .map(|(name, value)| format!("{name}:{value}"))
        .collect::<Vec<_>>()
        .join(";")
}

/// The light palette again as `--nbm-light-*`, which no media query changes: the admin
/// page's swatches paint with these, so a swatch always matches the light hex beside it.
fn light_vars(tokens: &[&str; 6]) -> String {
    VAR_NAMES
        .iter()
        .zip(tokens)
        .map(|(name, value)| format!("--nbm-light-{}:{value}", name.trim_start_matches("--nbm-")))
        .collect::<Vec<_>>()
        .join(";")
}

/// The light palette a brand's pages use, and the dark one when they have one.
///
/// With no dark palette and a light one given, the page is light only. With neither, or with
/// only a dark one, the built-in light palette stands in for the missing light one.
#[must_use]
pub fn palettes(brand: &Brand) -> ([&str; 6], Option<[&str; 6]>) {
    let light = brand.colors.as_ref().map_or(BUILTIN_LIGHT, palette_tokens);
    let dark = match (&brand.colors, &brand.colors_dark) {
        (_, Some(d)) => Some(palette_tokens(d)),
        (None, None) => Some(BUILTIN_DARK),
        (Some(_), None) => None,
    };
    (light, dark)
}

/// The stylesheet for a brand: the custom properties, then the fixed page rules.
#[must_use]
pub fn brand_css(brand: &Brand) -> Fragment {
    let (light, dark) = palettes(brand);
    let font = font_stack(brand.font.unwrap_or(Font::SystemSans));
    let radius = radius_value(brand.radius.unwrap_or(Radius::Medium));
    let scheme = if dark.is_some() {
        "light dark"
    } else {
        "light"
    };
    let mut out = format!(
        ":root{{color-scheme:{scheme};{};{};--nbm-font:{font};--nbm-radius:{radius}}}",
        vars(&light),
        light_vars(&light)
    );
    if let Some(d) = dark {
        out.push_str(&format!(
            "@media (prefers-color-scheme:dark){{:root{{{}}}}}",
            vars(&d)
        ));
    }
    out.push_str(PAGE_CSS);
    Fragment::trusted(out)
}

#[cfg(test)]
#[path = "css_tests.rs"]
mod tests;

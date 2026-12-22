//! WCAG 2.x contrast advice for the four palette pairs of contract §6.21.
use super::{Brand, HexColor, Palette};
use crate::error::{pointer_push, Warning, WarningCode};

const MIN_RATIO: f64 = 4.5;

fn channel(c: u8) -> f64 {
    let c = f64::from(c) / 255.0;
    if c <= 0.040_45 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn luminance(c: &HexColor) -> f64 {
    let [r, g, b] = c.rgb();
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

pub(super) fn ratio(a: &HexColor, b: &HexColor) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

struct Pair {
    fg_key: &'static str,
    fg_get: fn(&Palette) -> &HexColor,
    bg_get: fn(&Palette) -> &HexColor,
    fg: &'static str,
    bg: &'static str,
    fix: &'static str,
}

const PAIRS: [Pair; 4] = [
    Pair {
        fg_key: "text",
        fg_get: |p| &p.text,
        bg_get: |p| &p.background,
        fg: "Text",
        bg: "background",
        fix: "Darken text or lighten background.",
    },
    Pair {
        fg_key: "text",
        fg_get: |p| &p.text,
        bg_get: |p| &p.surface,
        fg: "Text",
        bg: "surface",
        fix: "Darken text or lighten surface.",
    },
    Pair {
        fg_key: "muted_text",
        fg_get: |p| &p.muted_text,
        bg_get: |p| &p.surface,
        fg: "Muted text",
        bg: "surface",
        fix: "Darken muted_text or lighten surface.",
    },
    Pair {
        fg_key: "accent_text",
        fg_get: |p| &p.accent_text,
        bg_get: |p| &p.accent,
        fg: "Accent text",
        bg: "accent",
        fix: "Darken or lighten accent_text, or change accent.",
    },
];

fn palette_warnings(p: &Palette, member: &str, out: &mut Vec<Warning>) {
    for pair in &PAIRS {
        let r = ratio((pair.fg_get)(p), (pair.bg_get)(p));
        if r < MIN_RATIO {
            let shown = (r * 10.0).floor() / 10.0; // never round a failing ratio up to 4.5
            out.push(Warning {
                code: WarningCode::LowContrast,
                field: format!("{}/{}", pointer_push("/spec/brand", member), pair.fg_key),
                message: format!(
                    "{} on the {} colour has a contrast of {shown:.1}:1; WCAG AA asks for 4.5:1.",
                    pair.fg, pair.bg
                ),
                fix: pair.fix.to_owned(),
            });
        }
    }
}

pub(super) fn warnings(b: &Brand) -> Vec<Warning> {
    let mut out = Vec::new();
    if let Some(p) = &b.colors {
        palette_warnings(p, "colors", &mut out);
    }
    if let Some(p) = &b.colors_dark {
        palette_warnings(p, "colors_dark", &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hc(s: &str) -> HexColor {
        HexColor::parse(s).unwrap()
    }

    #[test]
    fn black_on_white_is_21() {
        assert!((ratio(&hc("#000000"), &hc("#ffffff")) - 21.0).abs() < 1e-9);
        assert!((ratio(&hc("#ffffff"), &hc("#ffffff")) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn known_grey_ratio() {
        // #777777 on white is the classic 4.48:1 failure; #767676 passes at 4.54:1.
        assert!(ratio(&hc("#777777"), &hc("#ffffff")) < 4.5);
        assert!(ratio(&hc("#767676"), &hc("#ffffff")) >= 4.5);
    }
}

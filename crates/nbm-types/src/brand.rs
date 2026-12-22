//! The realm brand (contract §6.21): wire types, validation and diffing.
use crate::error::{pointer_push, NbmError, Warning};
use crate::text::text_rule;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

mod contrast;
mod shape;

fn leaf(rule: &str, fix: &str) -> NbmError {
    NbmError::invalid(rule.to_owned(), fix)
}

/// `#` and six lowercase hex digits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HexColor(String);
string_newtype!(HexColor);

impl HexColor {
    /// # Errors
    /// `invalid_value` unless `^#[0-9a-f]{6}$`.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let ok = s.len() == 7
            && s.starts_with('#')
            && s.bytes()
                .skip(1)
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        if !ok {
            return Err(leaf(
                "A colour must be `#` and six lowercase hex digits, ^#[0-9a-f]{6}$ (contract §6.21)",
                "Write it like #0b6e4f, in lowercase.",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// The red, green and blue channels.
    #[must_use]
    #[allow(clippy::expect_used)] // The invariant `^#[0-9a-f]{6}$` is established by `parse`.
    pub fn rgb(&self) -> [u8; 3] {
        let v = u32::from_str_radix(self.0.trim_start_matches('#'), 16)
            .expect("HexColor holds six hex digits");
        let [_, r, g, b] = v.to_be_bytes();
        [r, g, b]
    }
}

/// A language tag, `^[a-z]{2,3}(-[A-Za-z0-9]{1,8})*$`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LangTag(String);
string_newtype!(LangTag);

impl LangTag {
    /// # Errors
    /// `invalid_value` unless the tag matches the contract pattern.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let mut parts = s.split('-');
        let primary_ok = parts.next().is_some_and(|p| {
            (2..=3).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_lowercase())
        });
        let rest_ok = parts
            .all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_alphanumeric()));
        if !(primary_ok && rest_ok) {
            return Err(leaf(
                "A language tag must match ^[a-z]{2,3}(-[A-Za-z0-9]{1,8})*$ (contract §6.21)",
                "Use a tag such as en, fr or pt-BR.",
            ));
        }
        Ok(Self(s.to_owned()))
    }
}

/// Lowercase hex SHA-256, `^[0-9a-f]{64}$`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Hex(String);
string_newtype!(Sha256Hex);

impl Sha256Hex {
    /// # Errors
    /// `invalid_value` unless 64 lowercase hex digits.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(leaf(
                "An image hash must be 64 lowercase hex digits, ^[0-9a-f]{64}$ (contract §1)",
                "Use the sha256 returned by asset.put.",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// The lowercase hex of a 32-byte digest. Always valid, so it can't fail.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// A colour palette; all six keys are required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Palette {
    pub accent: HexColor,
    pub accent_text: HexColor,
    pub background: HexColor,
    pub surface: HexColor,
    pub text: HexColor,
    pub muted_text: HexColor,
}

impl Palette {
    pub(crate) fn entries(&self) -> [(&'static str, &HexColor); 6] {
        [
            ("accent", &self.accent),
            ("accent_text", &self.accent_text),
            ("background", &self.background),
            ("surface", &self.surface),
            ("text", &self.text),
            ("muted_text", &self.muted_text),
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Font {
    SystemSans,
    SystemSerif,
    SystemRounded,
    SystemMono,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Radius {
    None,
    Small,
    Medium,
    Large,
}

/// A reference to a stored image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageRef {
    pub sha256: Sha256Hex,
}

/// The logo: an image plus optional alt text (defaults to the display name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logo {
    pub sha256: Sha256Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
}

/// Page text for one language. Each slot is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextSlots {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_heading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_intro: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_heading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_intro: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_out_message: Option<String>,
}

impl TextSlots {
    fn slots_mut(&mut self) -> [(&'static str, &mut Option<String>, usize); 6] {
        [
            ("tab_title", &mut self.tab_title, 60),
            ("sign_in_heading", &mut self.sign_in_heading, 80),
            ("sign_in_intro", &mut self.sign_in_intro, 280),
            ("invite_heading", &mut self.invite_heading, 80),
            ("invite_intro", &mut self.invite_intro, 280),
            ("signed_out_message", &mut self.signed_out_message, 280),
        ]
    }
}

/// Page text keyed by language tag. v1 accepts at most one language.
pub type BrandText = BTreeMap<LangTag, TextSlots>;

/// The realm's brand. Every member is optional; the default is the built-in look.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Brand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colors: Option<Palette>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colors_dark: Option<Palette>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font: Option<Font>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius: Option<Radius>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<Logo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon: Option<ImageRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub text: BrandText,
}

impl Brand {
    /// Parses and fully validates a brand from request JSON. Leaf errors
    /// (colours, hashes, language tags) point at the exact member under
    /// `field_prefix` (for example `/spec/brand`). Returns the NFC-normalised brand.
    ///
    /// # Errors
    /// `unknown_field`, `missing_field` or `invalid_value` per contract §6.3.
    pub fn from_value(v: &Value, field_prefix: &str) -> Result<Self, NbmError> {
        shape::check(v, field_prefix)?;
        let brand: Brand = serde_json::from_value(v.clone()).map_err(|e| {
            NbmError::new(
                crate::ErrorCode::Internal,
                Some(field_prefix.to_owned()),
                format!("The brand passed the shape check but failed to deserialise: {e}"),
                "Report this as a bug.",
            )
        })?;
        brand.normalised(field_prefix)
    }

    /// Checks what the types can't: one language at most, text lengths and
    /// control characters, logo alt text.
    ///
    /// # Errors
    /// `invalid_value` pointing under `field_prefix`.
    pub fn validate(&self, field_prefix: &str) -> Result<(), NbmError> {
        self.clone().normalised(field_prefix).map(drop)
    }

    fn normalised(mut self, prefix: &str) -> Result<Self, NbmError> {
        if self.text.len() > 1 {
            return Err(NbmError::invalid(
                format!("The brand text accepts at most one language in v1; this one has {} (contract §6.21)", self.text.len()),
                "Keep a single language under text.",
            )
            .at(pointer_push(prefix, "text")));
        }
        if let Some(alt) = self.logo.as_mut().and_then(|l| l.alt.as_mut()) {
            *alt = text_rule(
                alt,
                1,
                120,
                &pointer_push(&pointer_push(prefix, "logo"), "alt"),
            )?;
        }
        for (lang, slots) in &mut self.text {
            for (name, slot, max) in slots.slots_mut() {
                if let Some(s) = slot.as_mut() {
                    *s = text_rule(
                        s,
                        1,
                        max,
                        &pointer_push(
                            &pointer_push(&pointer_push(prefix, "text"), lang.as_str()),
                            name,
                        ),
                    )?;
                }
            }
        }
        Ok(self)
    }

    /// Hashes of the images this brand names.
    #[must_use]
    pub fn image_hashes(&self) -> BTreeSet<Sha256Hex> {
        let logo = self.logo.as_ref().map(|l| l.sha256.clone());
        let favicon = self.favicon.as_ref().map(|f| f.sha256.clone());
        logo.into_iter().chain(favicon).collect()
    }

    /// WCAG 2.x contrast advice for each palette present (contract §6.21).
    #[must_use]
    pub fn contrast_warnings(&self) -> Vec<Warning> {
        contrast::warnings(self)
    }

    /// The paths that differ between two brands, as reported in
    /// `diff.realm.brand.changed` (contract §6.5): `colors.accent`,
    /// `colors_dark`, `font`, `radius`, `logo`, `favicon`, `text`. A palette
    /// added or removed as a whole is named once.
    #[must_use]
    pub fn changed_paths(old: &Brand, new: &Brand) -> Vec<String> {
        let mut out = Vec::new();
        for (name, a, b) in [
            ("colors", &old.colors, &new.colors),
            ("colors_dark", &old.colors_dark, &new.colors_dark),
        ] {
            match (a, b) {
                (Some(x), Some(y)) => {
                    for ((k, cx), (_, cy)) in x.entries().into_iter().zip(y.entries()) {
                        if cx != cy {
                            out.push(format!("{name}.{k}"));
                        }
                    }
                }
                (None, None) => {}
                _ => out.push(name.to_owned()),
            }
        }
        if old.font != new.font {
            out.push("font".to_owned());
        }
        if old.radius != new.radius {
            out.push("radius".to_owned());
        }
        if old.logo != new.logo {
            out.push("logo".to_owned());
        }
        if old.favicon != new.favicon {
            out.push("favicon".to_owned());
        }
        if old.text != new.text {
            out.push("text".to_owned());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;
    use serde_json::json;

    const P: &str = "/spec/brand";

    #[test]
    fn empty_is_builtin_look_and_roundtrips() {
        let b = Brand::from_value(&json!({}), P).unwrap();
        assert_eq!(b, Brand::default());
        assert_eq!(serde_json::to_value(&b).unwrap(), json!({}));
        assert!(b.contrast_warnings().is_empty());
    }

    #[test]
    fn full_example_roundtrips_and_hashes() {
        let h1 = "3".repeat(64);
        let h2 = "9".repeat(64);
        let v = json!({
            "colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0", "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"},
            "font": "system-serif", "radius": "small",
            "logo": {"sha256": h1, "alt": "Shop"}, "favicon": {"sha256": h2},
            "text": {"en": {"sign_in_heading": "Sign in to Shop"}}
        });
        let b = Brand::from_value(&v, P).unwrap();
        assert_eq!(serde_json::to_value(&b).unwrap(), v);
        assert_eq!(b.image_hashes().len(), 2);
        assert!(b.contrast_warnings().is_empty());
    }

    #[test]
    fn leaf_errors_point_at_member() {
        let cases = [
            (
                json!({"colors_dark": {"accent": "red", "accent_text": "#ffffff", "background": "#f7f5f0", "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"}}),
                "/spec/brand/colors_dark/accent",
            ),
            (
                json!({"logo": {"sha256": "ABC"}}),
                "/spec/brand/logo/sha256",
            ),
            (
                json!({"favicon": {"sha256": "x"}}),
                "/spec/brand/favicon/sha256",
            ),
            (json!({"text": {"EN": {}}}), "/spec/brand/text/EN"),
            (
                json!({"text": {"en": {"tab_title": ""}}}),
                "/spec/brand/text/en/tab_title",
            ),
            (
                json!({"text": {"en": {"sign_in_heading": "x".repeat(81)}}}),
                "/spec/brand/text/en/sign_in_heading",
            ),
            (
                json!({"text": {"en": {"invite_intro": "a\u{7}"}}}),
                "/spec/brand/text/en/invite_intro",
            ),
            (
                json!({"logo": {"sha256": "a".repeat(64), "alt": "x".repeat(121)}}),
                "/spec/brand/logo/alt",
            ),
        ];
        for (v, field) in cases {
            let e = Brand::from_value(&v, P).unwrap_err();
            assert_eq!(
                (e.code, e.field.as_deref()),
                (ErrorCode::InvalidValue, Some(field)),
                "{v}"
            );
        }
    }

    #[test]
    fn unknown_and_missing_members() {
        assert_eq!(
            Brand::from_value(&json!({"css": "x"}), P).unwrap_err().code,
            ErrorCode::UnknownField
        );
        assert_eq!(
            Brand::from_value(&json!({"colors": {"accent": "#000000"}}), P)
                .unwrap_err()
                .code,
            ErrorCode::MissingField
        );
        assert_eq!(
            Brand::from_value(&json!({"font": "comic"}), P)
                .unwrap_err()
                .code,
            ErrorCode::InvalidValue
        );
    }

    #[test]
    fn text_is_nfc_normalised() {
        let b = Brand::from_value(&json!({"text": {"fr": {"tab_title": "e\u{301}"}}}), P).unwrap();
        let slots = b.text.values().next().unwrap();
        assert_eq!(slots.tab_title.as_deref(), Some("\u{e9}"));
    }

    #[test]
    fn validate_refuses_two_languages_on_a_built_brand() {
        let mut b = Brand::default();
        b.text
            .insert(LangTag::parse("en").unwrap(), TextSlots::default());
        assert!(b.validate(P).is_ok());
        b.text
            .insert(LangTag::parse("pt-BR").unwrap(), TextSlots::default());
        assert_eq!(
            b.validate(P).unwrap_err().field.as_deref(),
            Some("/spec/brand/text")
        );
    }

    #[test]
    fn small_types() {
        assert_eq!(
            HexColor::parse("#0b6e4f").unwrap().rgb(),
            [0x0b, 0x6e, 0x4f]
        );
        for s in ["#0B6E4F", "0b6e4f", "#0b6e4", "#0b6e4fa", "#gggggg"] {
            assert!(HexColor::parse(s).is_err(), "{s}");
        }
        for s in ["en", "pt-BR", "zh-Hant-TW", "eng"] {
            assert!(LangTag::parse(s).is_ok(), "{s}");
        }
        for s in ["e", "en_US", "EN", "en-", "en-123456789", "engl"] {
            assert!(LangTag::parse(s).is_err(), "{s}");
        }
        assert!(Sha256Hex::parse(&"A".repeat(64)).is_err());
        assert!(Sha256Hex::parse(&"a".repeat(63)).is_err());
    }

    #[test]
    fn changed_paths_cover_every_member() {
        let pal = |a: &str| json!({"accent": a, "accent_text": "#ffffff", "background": "#f7f5f0", "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"});
        let old = Brand::from_value(&json!({"colors": pal("#000000"), "font": "system-sans", "text": {"en": {"tab_title": "A"}}}), P).unwrap();
        let new = Brand::from_value(
            &json!({"colors": pal("#111111"), "colors_dark": pal("#222222"), "radius": "large", "favicon": {"sha256": "a".repeat(64)},
                    "text": {"en": {"tab_title": "B"}}}),
            P,
        )
        .unwrap();
        assert_eq!(
            Brand::changed_paths(&old, &new),
            [
                "colors.accent",
                "colors_dark",
                "font",
                "radius",
                "favicon",
                "text"
            ]
        );
        assert!(Brand::changed_paths(&old, &old).is_empty());
    }

    #[test]
    fn dark_palette_warning_points_at_colors_dark() {
        let v = json!({"colors_dark": {"accent": "#4fc39a", "accent_text": "#4fc39a", "background": "#121412", "surface": "#1c1f1c", "text": "#ecebe6", "muted_text": "#a7a69f"}});
        let w = Brand::from_value(&v, P).unwrap().contrast_warnings();
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].field, "/spec/brand/colors_dark/accent_text");
        assert!(
            w[0].message
                .starts_with("Accent text on the accent colour has a contrast of 1.0:1;"),
            "{}",
            w[0].message
        );
    }
}

#[cfg(test)]
mod shape_tests {
    use super::*;
    use crate::ErrorCode::{InvalidValue, MissingField, UnknownField};
    use serde_json::json;

    fn err(v: Value) -> (crate::ErrorCode, String) {
        let e = Brand::from_value(&v, "/spec/brand").unwrap_err();
        (e.code, e.field.unwrap())
    }

    #[test]
    fn shape_errors_point_at_member_with_structural_codes() {
        let h = "a".repeat(64);
        assert_eq!(
            err(json!({"logo": {"sha256": h, "x": 1}})),
            (UnknownField, "/spec/brand/logo/x".into())
        );
        assert_eq!(
            err(json!({"colors": "red"})),
            (InvalidValue, "/spec/brand/colors".into())
        );
        assert_eq!(
            err(json!({"css": 1})),
            (UnknownField, "/spec/brand/css".into())
        );
        assert_eq!(
            err(json!({"colors": {"bogus": "#ABC"}})),
            (UnknownField, "/spec/brand/colors/bogus".into())
        );
        assert_eq!(
            err(json!({"colors": {"accent": "#000000"}})),
            (MissingField, "/spec/brand/colors/accent_text".into())
        );
        assert_eq!(
            err(json!({"logo": {}})),
            (MissingField, "/spec/brand/logo/sha256".into())
        );
        assert_eq!(
            err(json!({"font": "comic"})),
            (InvalidValue, "/spec/brand/font".into())
        );
        assert_eq!(
            err(json!({"radius": 3})),
            (InvalidValue, "/spec/brand/radius".into())
        );
        assert_eq!(
            err(json!({"logo": {"sha256": 5}})),
            (InvalidValue, "/spec/brand/logo/sha256".into())
        );
        assert_eq!(
            err(json!({"text": {"en": {"nope": "x"}}})),
            (UnknownField, "/spec/brand/text/en/nope".into())
        );
        assert_eq!(
            err(json!({"text": {"en": {"tab_title": 1}}})),
            (InvalidValue, "/spec/brand/text/en/tab_title".into())
        );
        assert_eq!(
            err(json!({"text": []})),
            (InvalidValue, "/spec/brand/text".into())
        );
        assert_eq!(err(json!([])), (InvalidValue, "/spec/brand".into()));
    }

    #[test]
    fn keys_are_pointer_escaped() {
        assert_eq!(
            err(json!({"a/b~c": 1})),
            (UnknownField, "/spec/brand/a~1b~0c".into())
        );
    }
}

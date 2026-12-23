//! The text rule shared by `display_name` and the brand text slots (contract §6.5, §6.21).
use crate::error::NbmError;
use unicode_normalization::UnicodeNormalization;

/// True for a character that changes how text is laid out or hides in it without showing:
/// bidi marks, embeddings, overrides and isolates, zero-width space, word joiner and the invisible
/// operators, the byte-order mark, line and paragraph separators, and the interlinear
/// annotation marks. Zero-width joiners and non-joiners stay: scripts and emoji need them.
fn is_layout_char(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// True for a character that draws nothing on its own: whitespace, the Unicode
/// `Default_Ignorable_Code_Point` set (which includes the joiners, variation selectors, the
/// Hangul fillers and the tag characters), and the braille blank U+2800. Text needs at least
/// one character outside this set; inside text these characters stay allowed.
fn is_blank_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// NFC-normalises `input`, counts characters (`min..=max`), refuses control
/// characters and bidi or invisible layout characters, and returns the normalised string. `field` is the JSON Pointer
/// the error points at.
///
/// # Errors
/// `invalid_value` when the length, a control character or a layout character breaks the rule.
pub fn text_rule(input: &str, min: usize, max: usize, field: &str) -> Result<String, NbmError> {
    let nfc: String = input.nfc().collect();
    let n = nfc.chars().count();
    if n < min || n > max {
        return Err(NbmError::invalid(
            format!(
                "The text must be {min}-{max} characters after NFC normalisation; this one has {n}"
            ),
            format!("Use between {min} and {max} characters."),
        )
        .at(field));
    }
    if nfc.chars().any(char::is_control) {
        return Err(NbmError::invalid(
            "The text must not contain control characters",
            "Remove control characters such as newlines, tabs and escapes.",
        )
        .at(field));
    }
    if nfc.chars().any(is_layout_char) {
        return Err(NbmError::invalid(
            "The text must not contain bidirectional overrides or invisible layout characters",
            "Remove characters such as U+202E, U+2066 to U+2069, U+200B and U+FEFF.",
        )
        .at(field));
    }
    if nfc.chars().all(is_blank_char) {
        return Err(NbmError::invalid(
            "The text must contain at least one visible character",
            "Add a letter, digit or symbol; spaces, joiners and blank fillers alone are not enough.",
        )
        .at(field));
    }
    Ok(nfc)
}

/// Stored text made safe to show, for text written before today's rule: control and layout
/// characters (see [`text_rule`]) dropped, NFC-normalised and cut to `max` characters.
/// `None` when nothing visible is left. The result passes [`text_rule`] with bounds `1..=max`.
#[must_use]
pub fn shown_text(input: &str, max: usize) -> Option<String> {
    let shown: String = input
        .chars()
        .filter(|c| !c.is_control() && !is_layout_char(*c))
        .nfc()
        .take(max)
        .collect();
    (!shown.chars().all(is_blank_char)).then_some(shown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfc_then_count() {
        let d = "e\u{301}".repeat(64);
        let out = text_rule(&d, 1, 64, "/x").unwrap();
        assert_eq!(out.chars().count(), 64);
        assert_eq!(out, "\u{e9}".repeat(64));
        assert!(text_rule(&"\u{e9}".repeat(65), 1, 64, "/x").is_err());
    }

    #[test]
    fn bounds_and_controls_point_at_field() {
        assert_eq!(
            text_rule("", 1, 64, "/spec/display_name")
                .unwrap_err()
                .field
                .as_deref(),
            Some("/spec/display_name")
        );
        assert!(text_rule("a\u{7}b", 1, 64, "/x").is_err());
        assert!(text_rule("a\nb", 1, 64, "/x").is_err());
        assert!(text_rule("a", 1, 64, "/x").is_ok());
    }

    #[test]
    fn bidi_overrides_and_invisible_layout_characters_are_refused() {
        for c in [
            '\u{200B}', '\u{200E}', '\u{200F}', '\u{061C}', '\u{2028}', '\u{2029}', '\u{202A}',
            '\u{202D}', '\u{202E}', '\u{2060}', '\u{2064}', '\u{2066}', '\u{2067}', '\u{2068}',
            '\u{2069}', '\u{FEFF}', '\u{FFF9}',
        ] {
            let e = text_rule(&format!("a{c}b"), 1, 64, "/x").unwrap_err();
            assert_eq!(e.field.as_deref(), Some("/x"), "{:04X}", u32::from(c));
        }
    }

    #[test]
    fn text_without_a_visible_character_is_refused() {
        for t in [
            "   ",
            "\u{200C}",
            "\u{200D}\u{200C}",
            " \u{200D} ",
            "\u{3000}",
            "\u{3164}",
            "\u{115F}\u{1160}",
            "\u{FFA0}",
            "\u{2800}\u{2800}",
            "\u{00AD}",
            "\u{034F}",
            "\u{FE0F}",
            "\u{180E}",
            "\u{E0020}",
            " \u{3164} ",
        ] {
            let e = text_rule(t, 1, 64, "/x").unwrap_err();
            assert_eq!(e.field.as_deref(), Some("/x"), "{t:?}");
        }
        assert!(text_rule(" a ", 1, 64, "/x").is_ok());
    }

    #[test]
    fn joiners_and_ordinary_scripts_are_kept() {
        for ok in [
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            "\u{1F468}\u{200D}\u{1F469}",
            "\u{5E9}\u{5DC}\u{5D5}\u{5DD}",
            "Zo\u{eb}",
            "\u{2764}\u{FE0F}",
            "a\u{3164}b",
        ] {
            assert_eq!(text_rule(ok, 1, 64, "/x").unwrap(), ok);
        }
    }

    #[test]
    fn shown_text_drops_what_the_rule_refuses() {
        assert_eq!(
            shown_text("Ann\u{202E}\u{200B}", 64).as_deref(),
            Some("Ann")
        );
        assert_eq!(shown_text("a\nb", 64).as_deref(), Some("ab"));
        assert_eq!(shown_text("e\u{301}x", 1).as_deref(), Some("\u{e9}"));
        assert_eq!(shown_text("\u{200B} \u{200D}", 64), None);
        assert_eq!(shown_text("", 64), None);
        for s in [
            "Ann\u{2066}x\u{2069}",
            &"y".repeat(300),
            " a\u{FEFF}",
            "e\u{200B}\u{301}",
        ] {
            let shown = shown_text(s, 64).unwrap();
            assert_eq!(text_rule(&shown, 1, 64, "/x").unwrap(), shown);
        }
    }
}

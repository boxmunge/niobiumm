//! The text rule shared by `display_name` and the brand text slots (contract §6.5, §6.21).
use crate::error::NbmError;
use unicode_normalization::UnicodeNormalization;

/// NFC-normalises `input`, counts characters (`min..=max`), refuses control
/// characters, and returns the normalised string. `field` is the JSON Pointer
/// the error points at.
///
/// # Errors
/// `invalid_value` when the length or a control character breaks the rule.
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
    Ok(nfc)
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
}

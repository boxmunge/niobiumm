//! Text from outside a role's control (file names, store columns) made safe to log: one
//! line, escaped, length-capped. Nothing printed through it can start a new log line.

/// The most characters of the input [`one_line`] keeps by default.
pub const LOG_TEXT_MAX: usize = 120;

/// `s` as one log-safe line: control characters, line and paragraph separators and
/// backslashes are escaped, and anything past `max` input characters becomes `…`.
#[must_use]
pub fn one_line(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max.saturating_mul(2)));
    for (i, c) in s.chars().enumerate() {
        if i >= max {
            out.push('…');
            break;
        }
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{85}') => {
                out.extend(c.escape_default());
            }
            c => out.push(c),
        }
    }
    out
}

/// Raw bytes (a file name, say) as one log-safe line: invalid UTF-8 shows as U+FFFD.
#[must_use]
pub fn bytes_one_line(b: &[u8], max: usize) -> String {
    one_line(&String::from_utf8_lossy(b), max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newlines_and_controls_are_escaped() {
        assert_eq!(
            one_line("a\nadmin: x\r\u{1b}[1m", 100),
            "a\\nadmin: x\\r\\u{1b}[1m"
        );
        assert_eq!(one_line("a\u{2028}b\\n", 100), "a\\u{2028}b\\\\n");
        assert!(!one_line("x\ny", 100).contains('\n'));
    }

    #[test]
    fn long_text_is_capped() {
        assert_eq!(one_line("abcdef", 3), "abc…");
        assert_eq!(one_line("abc", 3), "abc");
        assert_eq!(bytes_one_line(b"a\xffb\n", 10), "a\u{fffd}b\\n");
    }
}

//! Locale formatting for page text: dates and counts, built from catalogue messages.
use super::msg::Msg;
use crate::log::civil;
use nbm_types::{ErrorCode, NbmError};

const MONTHS: [Msg; 12] = [
    Msg::FormatMonth01,
    Msg::FormatMonth02,
    Msg::FormatMonth03,
    Msg::FormatMonth04,
    Msg::FormatMonth05,
    Msg::FormatMonth06,
    Msg::FormatMonth07,
    Msg::FormatMonth08,
    Msg::FormatMonth09,
    Msg::FormatMonth10,
    Msg::FormatMonth11,
    Msg::FormatMonth12,
];

/// A UTC date such as `20 December 2025`, as plain text. Callers must pass a validated
/// timestamp; out-of-range input is a loud bug, not something to display.
///
/// # Errors
/// `internal` when `secs` is outside the years 1970 to 9999.
pub fn date(secs: i64) -> Result<String, NbmError> {
    let out_of_range = || {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{secs} is outside the years 1970 to 9999"),
            "report this as a bug",
        )
    };
    let (year, month, day) = civil(secs).ok_or_else(out_of_range)?;
    let name = usize::try_from(month.saturating_sub(1))
        .ok()
        .and_then(|i| MONTHS.get(i))
        .ok_or_else(out_of_range)?
        .text()?;
    Msg::FormatDate.fill(&[
        ("day", &day.to_string()),
        ("month", name),
        ("year", &year.to_string()),
    ])
}

/// A UTC date and time such as `20 December 2025 at 14:05 UTC`, as plain text. The time is
/// `HH:MM` in zero-padded digits.
///
/// # Errors
/// `internal` when `secs` is outside the years 1970 to 9999.
pub fn date_time(secs: i64) -> Result<String, NbmError> {
    let day = date(secs)?;
    let rem = secs.rem_euclid(86_400);
    let time = format!("{:02}:{:02}", rem / 3_600, rem % 3_600 / 60);
    Msg::FormatDateTime.fill(&[("date", &day), ("time", &time)])
}

/// `n` with its English plural: `one` when `n == 1`, otherwise `other`. Both messages take
/// `{count}`.
///
/// # Errors
/// `internal` when the chosen message does not take exactly `{count}`.
pub fn count(n: u64, one: Msg, other: Msg) -> Result<String, NbmError> {
    let msg = if n == 1 { one } else { other };
    msg.fill(&[("count", &n.to_string())])
}

#[cfg(test)]
#[path = "format_tests.rs"]
mod tests;

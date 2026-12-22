//! RFC 3339 UTC, second precision, `Z` suffix (contract §1 `time`).
use nbm_types::{ErrorCode, NbmError};

/// 9999-12-31T23:59:59Z: the last second the contract's four-digit year can print.
const MAX_SECS: i64 = 253_402_300_799;

/// # Errors
/// `internal` when `secs` is outside year 0000 to 9999 (a corrupt stored time).
#[allow(clippy::arithmetic_side_effects, clippy::as_conversions)] // bounded by MAX_SECS
pub fn rfc3339(secs: i64) -> Result<String, NbmError> {
    if !(0..=MAX_SECS).contains(&secs) {
        return Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!("A stored time ({secs}) is outside the years 1970 to 9999."),
            "Restore the realm from a snapshot; its data is damaged.",
        ));
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant), days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    ))
}

/// `yyyymmddThhmmssZ`: [`rfc3339`] without the `-` and `:`, for file names.
///
/// # Errors
/// `internal` when `secs` is out of range.
pub fn stamp(secs: i64) -> Result<String, NbmError> {
    Ok(rfc3339(secs)?.replace(['-', ':'], ""))
}

/// As [`rfc3339`] for an unsigned stored time.
///
/// # Errors
/// `internal` when out of range.
pub fn rfc3339_u64(secs: u64) -> Result<String, NbmError> {
    rfc3339(i64::try_from(secs).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(rfc3339(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_766_140_800).unwrap(), "2025-12-19T10:40:00Z");
        assert_eq!(rfc3339(951_782_400).unwrap(), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(MAX_SECS).unwrap(), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn stamp_formats() {
        assert_eq!(stamp(1_766_140_800).unwrap(), "20251219T104000Z");
    }

    #[test]
    fn refuses_out_of_range() {
        assert!(rfc3339(-1).is_err());
        assert!(rfc3339(MAX_SECS + 1).is_err());
        assert!(rfc3339_u64(u64::MAX).is_err());
    }
}

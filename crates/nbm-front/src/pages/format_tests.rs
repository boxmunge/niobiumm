#![allow(clippy::unwrap_used)]
use super::{count, date, date_time};
use crate::pages::msg::Msg;

#[test]
fn date_en() {
    assert_eq!(date(1_766_188_800).unwrap(), "20 December 2025");
    assert_eq!(date(0).unwrap(), "1 January 1970");
    assert!(date(-1).is_err());
    assert_eq!(date(253_402_300_799).unwrap(), "31 December 9999");
    assert!(date(253_402_300_800).is_err());
    assert_eq!(date(951_782_400).unwrap(), "29 February 2000");
    // 2025-01-31 23:59:59 and the next second.
    assert_eq!(date(1_738_367_999).unwrap(), "31 January 2025");
    assert_eq!(date(1_738_368_000).unwrap(), "1 February 2025");
}

#[test]
fn count_plural() {
    let c = |n| count(n, Msg::AdminPasskeyCountOne, Msg::AdminPasskeyCountOther).unwrap();
    assert_eq!(c(0), "0 passkeys");
    assert_eq!(c(1), "1 passkey");
    assert_eq!(c(2), "2 passkeys");
}

#[test]
fn date_time_en() {
    assert_eq!(
        date_time(1_766_239_500).unwrap(),
        "20 December 2025 at 14:05 UTC"
    );
    assert_eq!(date_time(0).unwrap(), "1 January 1970 at 00:00 UTC");
    assert_eq!(
        date_time(1_738_367_999).unwrap(),
        "31 January 2025 at 23:59 UTC"
    );
    assert!(date_time(-1).is_err());
}

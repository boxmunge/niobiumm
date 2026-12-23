//! The realm's abuse limits (contract §6.5 `spec.limits`). The stored block holds
//! only the keys the owner gave; an absent key means its default.
use nbm_types::NbmError;
use serde::{Deserialize, Serialize};

/// `(key, default, min, max)` for each limit, in contract order. One table feeds the field
/// list, `RANGES` and the defaults, so a key can't meet another key's default.
macro_rules! limits {
    ($($f:ident: $def:literal, $min:literal, $max:literal;)*) => {
        /// `(key, default, min, max)` for the eight limits, in contract order.
        pub const RANGES: [(&str, u32, u32, u32); 8] = [$((stringify!($f), $def, $min, $max)),*];

        /// The owner's limits; `None` is the default.
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct Limits {
            $(#[serde(default, skip_serializing_if = "Option::is_none")] pub $f: Option<u32>,)*
        }

        /// Every limit with its default filled in.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct Effective {
            $(pub $f: u32,)*
        }

        impl Limits {
            /// The value of each key in `RANGES` order; `None` when unset.
            fn values(&self) -> [Option<u32>; 8] {
                [$(self.$f),*]
            }

            /// The limits with defaults applied.
            #[must_use]
            pub fn effective(&self) -> Effective {
                Effective {
                    $($f: self.$f.unwrap_or($def),)*
                }
            }
        }
    };
}

limits! {
    enrolments_per_client_per_10min: 1_000, 10, 100_000;
    live_enrolments_per_realm: 20_000, 100, 200_000;
    ceremony_starts_per_ip_per_min: 300, 10, 10_000;
    ceremonies_per_ip: 200, 10, 10_000;
    ceremonies_per_realm: 20_000, 1_000, 200_000;
    failures_per_ip_per_10min: 300, 10, 10_000;
    authorize_per_ip_per_min: 600, 10, 10_000;
    journal_quota_mib: 1_024, 64, 65_536;
}

impl Limits {
    /// True when no key is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values().iter().all(Option::is_none)
    }

    /// # Errors
    /// `invalid_value` at `<field_prefix>/<key>` for a value outside its range.
    pub fn check(&self, field_prefix: &str) -> Result<(), NbmError> {
        for (v, (key, _, min, max)) in self.values().into_iter().zip(RANGES) {
            if let Some(v) = v.filter(|v| !(min..=max).contains(v)) {
                return Err(NbmError::invalid(
                    format!("{key} is {v}; it must be between {min} and {max}."),
                    format!("Choose a value from {min} to {max}, or omit the key for the default."),
                )
                .at(format!("{field_prefix}/{key}")));
            }
        }
        Ok(())
    }
}

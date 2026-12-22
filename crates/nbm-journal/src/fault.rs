//! Fault injection for crash tests. The mechanism lives in `nbm_types::fault`; this module
//! re-exports it and keeps the `fault_point!` macro.
pub use nbm_types::fault::*;

/// Marks a crash point. Whether it can fire is decided by `nbm-journal`'s own `test-hooks`
/// feature, so a crate using this macro enables `nbm-journal/test-hooks` from its own.
#[macro_export]
macro_rules! fault_point {
    ($name:expr) => {
        $crate::fault::hit($name)
    };
}

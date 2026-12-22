//! Crash points for `front`. `fault_point!(name)` aborts the process when `NBM_FAULT` equals
//! `name` in a `test-hooks` build, and compiles to nothing otherwise.
pub use nbm_types::fault::hit;

/// Marks a crash point.
#[macro_export]
macro_rules! fault_point {
    ($name:expr) => {
        $crate::fault::hit($name)
    };
}

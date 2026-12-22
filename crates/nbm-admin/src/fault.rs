//! Crash points. `fault_point!(name)` aborts the process when `NBM_FAULT` equals `name`,
//! under `test-hooks`; otherwise it compiles to nothing. The decision lives in
//! `nbm-journal`, whose `test-hooks` feature this crate's feature turns on.

/// Aborts if `NBM_FAULT` names this point (a no-op without `test-hooks`).
pub fn hit(name: &str) {
    nbm_journal::fault::hit(name);
}

#[macro_export]
macro_rules! fault_point {
    ($name:expr) => {
        $crate::fault::hit($name)
    };
}

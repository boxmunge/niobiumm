//! Fault injection for crash tests. With the `test-hooks` feature, `fault_point!(name)`
//! aborts the process when the environment variable `NBM_FAULT` equals `name`. Without the
//! feature it compiles to nothing.

/// The fault points inside the commit sequence, in the order they are reached.
pub const COMMIT_POINTS: &[&str] = &[
    "commit.intent_written",
    "commit.appended",
    "commit.store_committed",
    "commit.witness_written",
];

/// Called with the name of every fault point reached (tests copy the on-disk state there,
/// which is exactly what an abort at that point would leave).
#[cfg(feature = "test-hooks")]
pub type Observer = Box<dyn Fn(&str) + Send + Sync>;

#[cfg(feature = "test-hooks")]
static OBSERVER: std::sync::Mutex<Option<Observer>> = std::sync::Mutex::new(None);

/// Installs (or, with `None`, removes) the process-wide fault-point observer.
#[cfg(feature = "test-hooks")]
pub fn set_observer(observer: Option<Observer>) {
    *OBSERVER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = observer;
}

/// Aborts the process if `NBM_FAULT` names this point; otherwise tells the observer.
#[cfg(feature = "test-hooks")]
pub fn hit(name: &str) {
    if std::env::var_os("NBM_FAULT").is_some_and(|v| v == name) {
        std::process::abort();
    }
    let guard = OBSERVER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(observe) = guard.as_ref() {
        observe(name);
    }
}

/// No-op without `test-hooks`.
#[cfg(not(feature = "test-hooks"))]
#[inline(always)]
pub fn hit(_name: &str) {}

#[cfg(test)]
#[path = "fault_tests.rs"]
mod tests;

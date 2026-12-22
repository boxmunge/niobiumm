//! Shared harness for every fuzz target: the fixture realm, the per-process scratch
//! directory, the time-budget guard, header-map builders and the error-completeness check.
//!
//! A panic here is how a target reports a broken property. A panic whose message starts with
//! `fixture:` is a harness failure, never a finding in the code under test.
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use nbm_store::RealmConfig;
use nbm_types::{NbmError, RealmId};

/// The fixture realm's auth host.
pub const FIXTURE_HOST: &str = "auth.example.com";

const FIXTURE_JSON: &str = include_str!("../fixtures/realm.json");

/// The most `Cookie`/`Origin` values [`headers`] builds from one input.
const MAX_HEADER_VALUES: usize = 16;

fn budget_ms() -> Option<u128> {
    static BUDGET: OnceLock<Option<u128>> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let raw = std::env::var("NBM_FUZZ_BUDGET_MS").ok()?;
        match raw.parse::<u128>() {
            Ok(ms) => Some(ms),
            Err(e) => panic!("fixture: NBM_FUZZ_BUDGET_MS={raw:?} is not a number: {e}"),
        }
    })
}

/// Runs `f`. When `NBM_FUZZ_BUDGET_MS` is set (the timing pass), panics if `f` took longer.
pub fn timed<R>(f: impl FnOnce() -> R) -> R {
    let start = Instant::now();
    let r = f();
    if let Some(budget) = budget_ms() {
        let ms = start.elapsed().as_millis();
        assert!(ms <= budget, "over budget: {ms} ms > {budget} ms");
    }
    r
}

/// The fixture realm (`fuzz/fixtures/realm.json`), parsed once.
pub fn fixture_realm() -> &'static RealmConfig {
    static CFG: OnceLock<RealmConfig> = OnceLock::new();
    CFG.get_or_init(|| match serde_json::from_str(FIXTURE_JSON) {
        Ok(c) => c,
        Err(e) => panic!("fixture: realm.json does not parse: {e}"),
    })
}

/// The fixture realm's id.
pub fn fixture_realm_id() -> &'static RealmId {
    &fixture_realm().realm.realm_id
}

/// One scratch directory per process, under `$TMPDIR`.
pub fn scratch() -> &'static Path {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIR.get_or_init(
        || match tempfile::Builder::new().prefix("nbm-fuzz-").tempdir() {
            Ok(d) => d,
            Err(e) => panic!("fixture: cannot create the scratch directory: {e}"),
        },
    )
    .path()
}

/// Removes every entry in [`scratch`]. Targets call it at the start of each input.
pub fn reset_scratch() {
    let dir = scratch();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => panic!("fixture: cannot list {}: {e}", dir.display()),
    };
    for entry in entries {
        let path = match entry {
            Ok(en) => en.path(),
            Err(e) => panic!("fixture: cannot list {}: {e}", dir.display()),
        };
        let removed = if path.is_dir() && !path.is_symlink() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if let Err(e) = removed {
            panic!("fixture: cannot remove {}: {e}", path.display());
        }
    }
}

/// Writes `bytes` to `<scratch>/<name>` and returns the path. The scratch directory must hold
/// nothing else: a leftover from an earlier input would make results order-dependent.
pub fn write_scratch(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = scratch();
    if cfg!(debug_assertions) {
        let others: Vec<_> = match std::fs::read_dir(dir) {
            Ok(e) => e.filter_map(Result::ok).map(|en| en.file_name()).collect(),
            Err(e) => panic!("fixture: cannot list {}: {e}", dir.display()),
        };
        assert!(
            others.iter().all(|n| n.as_os_str() == name),
            "fixture: scratch_is_reset_per_input: {} holds {others:?} before writing {name}",
            dir.display()
        );
    }
    let path = dir.join(name);
    if let Err(e) = std::fs::write(&path, bytes) {
        panic!("fixture: cannot write {}: {e}", path.display());
    }
    path
}

/// Writes several files for one input. Like [`write_scratch`], the scratch directory must hold
/// nothing else first.
pub fn write_scratch_all(files: &[(String, &[u8])]) -> Vec<PathBuf> {
    let dir = scratch();
    if cfg!(debug_assertions) {
        let n = match std::fs::read_dir(dir) {
            Ok(e) => e.count(),
            Err(e) => panic!("fixture: cannot list {}: {e}", dir.display()),
        };
        assert_eq!(
            n,
            0,
            "fixture: scratch_is_reset_per_input: {} is not empty",
            dir.display()
        );
    }
    files
        .iter()
        .map(|(name, bytes)| {
            let path = dir.join(name);
            if let Err(e) = std::fs::write(&path, bytes) {
                panic!("fixture: cannot write {}: {e}", path.display());
            }
            path
        })
        .collect()
}

/// Asserts `path` names an entry directly inside the scratch directory: no `.` or `..`
/// component, and its parent is the scratch directory once both are canonical.
pub fn assert_in_scratch(path: &Path) {
    use std::path::Component;
    assert!(
        path.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "path {} has a relative component",
        path.display()
    );
    let parent = path
        .parent()
        .unwrap_or_else(|| panic!("path {} has no parent", path.display()));
    // A parent that doesn't exist can't be the scratch directory: that is a finding.
    let parent = parent
        .canonicalize()
        .unwrap_or_else(|e| panic!("path {} is outside the scratch dir: {e}", path.display()));
    let dir = match scratch().canonicalize() {
        Ok(c) => c,
        Err(e) => panic!("fixture: cannot canonicalise {}: {e}", scratch().display()),
    };
    assert_eq!(
        parent,
        dir,
        "path {} is outside the scratch dir",
        path.display()
    );
}

/// The process's MAC key for the cookie and form-token targets: random per process; a crash
/// still reproduces because the targets compute every MAC themselves.
pub fn mac_key() -> &'static nbm_front::cookies::MacKey {
    static KEY: OnceLock<nbm_front::cookies::MacKey> = OnceLock::new();
    KEY.get_or_init(|| match nbm_front::cookies::MacKey::generate() {
        Ok(k) => k,
        Err(e) => panic!("fixture: no MAC key: {e:?}"),
    })
}

/// Asserts a refusal is complete: a valid code, a non-empty message and a non-empty fix.
pub fn assert_complete(e: &NbmError) {
    let code = e.code.as_str();
    assert!(
        !code.is_empty() && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
        "error code {code:?} is not a valid code: {e:?}"
    );
    assert!(!e.message.is_empty(), "error has an empty message: {e:?}");
    assert!(!e.fix.is_empty(), "error has an empty fix: {e:?}");
}

/// A header map with up to 16 `name` values: `data` split on `0x00`. A part that isn't a valid
/// header value is skipped, as hyper refuses it before the app sees it.
pub fn headers(name: HeaderName, data: &[u8]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for part in data.split(|&b| b == 0).take(MAX_HEADER_VALUES) {
        if let Ok(v) = HeaderValue::from_bytes(part) {
            map.append(name.clone(), v);
        }
    }
    map
}

/// `data` split at its first `0x00`, or `(data, &[])` when it has none.
pub fn split2(data: &[u8]) -> (&[u8], &[u8]) {
    match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[]),
    }
}

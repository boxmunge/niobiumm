//! The realms set aside at start-up, kept across restarts of the same `niobiumm` binary in
//! `run/niobiumm/admin/set-aside`, so a realm whose start-up work ended admin ends it at
//! most once per binary.
//!
//! The file's first line is `binary <sha256 of the running executable>`; each further line is
//! `aside <step> <realm_id>`. It is written to a new file and renamed into place. A start of
//! another binary drops it (that binary tries every realm again); `restore.finalise` and
//! `realm.tombstone` take their realm out of it. With no realm set aside there is no file.
use crate::paths::Paths;
use crate::server::io_fail;
use nbm_types::{NbmError, RealmId};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

/// Realms set aside, with the start-up step that ended admin while it worked on each.
pub(crate) type Aside = BTreeMap<RealmId, String>;

fn file(paths: &Paths) -> PathBuf {
    paths.admin_dir().join("set-aside")
}

/// The SHA-256 of the running executable, in hex.
fn binary_id(paths: &Paths) -> Result<String, String> {
    #[cfg(feature = "test-hooks")]
    if let Ok(id) = std::fs::read_to_string(paths.admin_dir().join("test-binary-id")) {
        return Ok(id.trim().to_owned());
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = paths;
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the executable: {e}"))?;
    let mut f =
        std::fs::File::open(&exe).map_err(|e| format!("cannot open {}: {e}", exe.display()))?;
    let (mut hash, mut buf) = (Sha256::new(), vec![0u8; 64 * 1024]);
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
        match buf.get(..n) {
            Some([]) | None => break,
            Some(chunk) => hash.update(chunk),
        }
    }
    let digest: [u8; 32] = hash.finalize().into();
    Ok(nbm_store::witness::hex32(&digest))
}

fn parse(text: &str, binary: &str) -> Option<Aside> {
    let mut lines = text.lines();
    if lines.next() != Some(format!("binary {binary}").as_str()) {
        return None;
    }
    let mut out = Aside::new();
    for line in lines {
        let mut parts = line.split(' ');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("aside"), Some(step), Some(id), None) => match RealmId::parse(id) {
                Ok(id) => {
                    out.insert(id, step.to_owned());
                }
                Err(_) => {
                    eprintln!("admin: {line:?} in the set-aside file names no realm; ignored")
                }
            },
            _ => {
                eprintln!("admin: the set-aside file holds a line it can't read, ignored: {line:?}")
            }
        }
    }
    Some(out)
}

/// The realms set aside by an earlier start of this same binary. The file of another binary
/// (or one whose binary can't be read) is removed: every realm is tried again.
///
/// # Errors
/// `internal` when the file exists but can't be read or removed.
pub(crate) fn load(paths: &Paths) -> Result<Aside, NbmError> {
    let path = file(paths);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Aside::new()),
        Err(e) => return Err(io_fail("cannot read", &path, &e)),
    };
    let kept = match binary_id(paths) {
        Ok(binary) => parse(&text, &binary),
        Err(why) => {
            eprintln!("admin: the running binary can't be identified ({why}); realms set aside by an earlier start are tried again");
            None
        }
    };
    match kept {
        Some(aside) => {
            for (id, step) in &aside {
                eprintln!("admin: {id} stays set aside: an earlier start of this binary ended during its {step}");
            }
            Ok(aside)
        }
        None => {
            eprintln!(
                "admin: the set-aside file is from another binary; every realm is tried again"
            );
            std::fs::remove_file(&path).map_err(|e| io_fail("cannot remove", &path, &e))?;
            Ok(Aside::new())
        }
    }
}

/// Records `aside` for later starts of this binary (no file when it is empty).
///
/// # Errors
/// `internal` when the file can't be written, renamed or removed, or the binary can't be
/// identified while a realm is set aside.
pub(crate) fn save(paths: &Paths, aside: &Aside) -> Result<(), NbmError> {
    let path = file(paths);
    if aside.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(io_fail("cannot remove", &path, &e))
            }
            _ => Ok(()),
        };
    }
    let binary = binary_id(paths).map_err(|why| {
        NbmError::new(
            nbm_types::ErrorCode::Internal,
            None,
            format!("the realms set aside can't be recorded: the running binary can't be identified ({why})"),
            "Check that admin can read its own executable.",
        )
    })?;
    let mut text = format!("binary {binary}\n");
    for (id, step) in aside {
        text.push_str(&format!("aside {step} {id}\n"));
    }
    let tmp = paths.admin_dir().join("set-aside.new");
    std::fs::write(&tmp, text).map_err(|e| io_fail("cannot write", &tmp, &e))?;
    std::fs::rename(&tmp, &path).map_err(|e| io_fail("cannot rename", &path, &e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_kept_only_for_the_binary_that_wrote_it() {
        let a = RealmId::parse("rlm_01jf0000000000000000000001").unwrap();
        let text = format!("binary b1\naside flush {a}\ngarbage\n");
        assert_eq!(
            parse(&text, "b1"),
            Some(Aside::from([(a, "flush".to_owned())]))
        );
        assert_eq!(parse(&text, "b2"), None);
        assert_eq!(parse("", "b1"), None);
    }
}

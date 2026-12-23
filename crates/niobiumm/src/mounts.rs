//! Mount checks (contract §2.3). Each role refuses to start naming the first path that is
//! missing or, where the table says rw, not writable. Read-only mounts can't be told from
//! writable ones without a write, which a read-only role must never attempt, so those are
//! checked for existence and readability only.
use crate::cli::Role;
use nbm_admin::paths::Paths;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub path: PathBuf,
    pub access: Access,
    pub file: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MountError {
    pub path: PathBuf,
    pub problem: String,
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mount {}: {}", self.path.display(), self.problem)
    }
}

/// The mounts `role` needs, in contract §2.3 table order.
#[must_use]
pub fn required(role: Role, root: &Path) -> Vec<Mount> {
    use Access::{ReadOnly as Ro, ReadWrite as Rw};
    let p = Paths::new(root.to_path_buf());
    let dir = |path: PathBuf, access| Mount {
        path,
        access,
        file: false,
    };
    match role {
        Role::Front => vec![
            dir(p.data_dir(), Rw),
            dir(p.config_dir(), Ro),
            dir(p.witness_dir(), Ro),
            dir(p.signer_dir(), Ro),
            Mount {
                path: p.proxy_token(),
                access: Ro,
                file: true,
            },
        ],
        Role::Signer => vec![dir(p.keys_dir(), Rw), dir(p.signer_dir(), Rw)],
        Role::Admin => vec![
            dir(p.data_dir(), Rw),
            dir(p.config_dir(), Rw),
            dir(p.journal_dir(), Rw),
            dir(p.witness_dir(), Rw),
            dir(p.export_dir(), Rw),
            dir(p.signer_dir(), Ro),
            dir(p.admin_dir(), Rw),
        ],
    }
}

fn err(m: &Mount, problem: impl Into<String>) -> MountError {
    MountError {
        path: m.path.clone(),
        problem: problem.into(),
    }
}

fn check_one(role: Role, m: &Mount) -> Result<(), MountError> {
    let meta =
        std::fs::metadata(&m.path).map_err(|e| err(m, format!("missing or unreadable ({e})")))?;
    if m.file {
        if !meta.is_file() {
            return Err(err(m, "is not a file"));
        }
        let text = std::fs::read_to_string(&m.path)
            .map_err(|e| err(m, format!("cannot read it ({e})")))?;
        let token = text.strip_suffix('\n').unwrap_or(&text);
        let ok = token.len() == 64
            && token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        return if ok {
            Ok(())
        } else {
            Err(err(m, "must hold 64 lowercase hex characters"))
        };
    }
    if !meta.is_dir() {
        return Err(err(m, "is not a directory"));
    }
    std::fs::read_dir(&m.path).map_err(|e| err(m, format!("cannot be read ({e})")))?;
    if m.access == Access::ReadWrite {
        let probe = m.path.join(probe_name(role)?);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => err(
                    m,
                    format!("its probe file {} already exists", probe.display()),
                ),
                _ => err(m, format!("must be writable by {} ({e})", role.name())),
            })?;
        std::fs::remove_file(&probe).map_err(|e| {
            err(
                m,
                format!("cannot remove its probe file {} ({e})", probe.display()),
            )
        })?;
    }
    Ok(())
}

/// A probe name no other role can know in advance: some rw mounts are shared.
fn probe_name(role: Role) -> Result<String, MountError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| MountError {
        path: PathBuf::new(),
        problem: format!("no randomness for the mount probe ({e})"),
    })?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(".mount-probe-{}-{hex}", role.name()))
}

/// Checks every mount `role` needs under `root`.
///
/// # Errors
/// The first mismatch, naming the path.
pub fn check(role: Role, root: &Path) -> Result<(), MountError> {
    required(role, root)
        .iter()
        .try_for_each(|m| check_one(role, m))
}

/// One line per mount, for the role's start-up log.
#[must_use]
pub fn describe(role: Role, root: &Path) -> String {
    required(role, root)
        .iter()
        .map(|m| {
            format!(
                "{} {}",
                m.path.display(),
                if m.access == Access::ReadWrite {
                    "rw"
                } else {
                    "ro"
                }
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_planted_file_does_not_block_the_writability_check() {
        let dir = std::env::temp_dir().join(probe_name(Role::Admin).unwrap());
        std::fs::create_dir(&dir).unwrap();
        // The name the probe used to have, which another writer of the mount could guess.
        let pid = std::process::id();
        std::fs::write(dir.join(format!(".mount-probe-admin-{pid}")), b"").unwrap();
        let m = Mount {
            path: dir.clone(),
            access: Access::ReadWrite,
            file: false,
        };
        let r = check_one(Role::Admin, &m);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(r, Ok(()));
    }

    #[test]
    fn probe_names_are_unpredictable() {
        let (a, b) = (
            probe_name(Role::Admin).unwrap(),
            probe_name(Role::Admin).unwrap(),
        );
        assert!(a != b && a.len() == ".mount-probe-admin-".len() + 32);
    }
}

//! Command-line parsing (contract §2.1): `niobiumm <front|signer|admin> [--root DIR]` and
//! `niobiumm healthcheck <role>`. No configuration other than the arguments exists. Flags
//! that only tests need exist only in `test-hooks` builds; anything else exits 2.
#[cfg(feature = "test-hooks")]
use nbm_types::{ClientId, UserId};
use std::path::PathBuf;
use std::time::Duration;

pub const USAGE: &str = "usage: niobiumm <front|signer|admin> [--root DIR]\n       niobiumm healthcheck <front|signer|admin> [--root DIR]";

pub const FRONT_UID: u32 = 64101;
pub const SIGNER_UID: u32 = 64102;
pub const ADMIN_UID: u32 = 64103;
pub const SHARED_GID: u32 = 64100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Front,
    Signer,
    Admin,
}

impl Role {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "front" => Some(Self::Front),
            "signer" => Some(Self::Signer),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Front => "front",
            Self::Signer => "signer",
            Self::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Run,
    Healthcheck,
}

/// Options only test builds accept.
#[derive(Debug, Clone)]
pub struct Overrides {
    pub front_uid: u32,
    pub signer_uid: u32,
    pub admin_uid: u32,
    pub gid: u32,
    pub tick: Option<Duration>,
    pub idle_close: Option<Duration>,
    /// `front`'s TCP port (when 0, the bound port is in the `listening` log line).
    pub port: Option<u16>,
    /// How long `front` retries the signer socket at start-up.
    pub signer_wait: Option<Duration>,
    /// The conformance-suite shims: `--conformance-autologin` and
    /// `--conformance-pkce-waiver`.
    #[cfg(feature = "test-hooks")]
    pub conformance: nbm_front::oidc::conformance::Conformance,
}

#[derive(Debug, Clone)]
pub struct Cli {
    pub mode: Mode,
    pub role: Role,
    pub root: PathBuf,
    pub o: Overrides,
}

#[cfg(feature = "test-hooks")]
fn num<T: std::str::FromStr>(flag: &str, v: Option<String>) -> Result<T, String> {
    let v = v.ok_or_else(|| format!("{flag} needs a value"))?;
    v.parse()
        .map_err(|_| format!("{flag}: `{v}` is not a number"))
}

#[cfg(feature = "test-hooks")]
fn id<T>(
    flag: &str,
    v: Option<String>,
    parse: fn(&str) -> Result<T, nbm_types::NbmError>,
) -> Result<T, String> {
    let v = v.ok_or_else(|| format!("{flag} needs a value"))?;
    parse(&v).map_err(|e| format!("{flag}: {}", e.message))
}

/// Parses everything after the program name.
///
/// # Errors
/// A one-line complaint; the caller prints it with [`USAGE`] and exits 2.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Cli, String> {
    let mut args = args.into_iter();
    let first = args.next().ok_or("missing role")?;
    let (mode, role_arg) = if first == "healthcheck" {
        (
            Mode::Healthcheck,
            args.next().ok_or("healthcheck needs a role")?,
        )
    } else {
        (Mode::Run, first)
    };
    let role = Role::parse(&role_arg).ok_or_else(|| format!("unknown role `{role_arg}`"))?;
    let mut cli = Cli {
        mode,
        role,
        root: PathBuf::from("/"),
        o: Overrides {
            front_uid: FRONT_UID,
            signer_uid: SIGNER_UID,
            admin_uid: ADMIN_UID,
            gid: SHARED_GID,
            tick: None,
            idle_close: None,
            port: None,
            signer_wait: None,
            #[cfg(feature = "test-hooks")]
            conformance: nbm_front::oidc::conformance::Conformance::default(),
        },
    };
    let mut root_seen = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--root" => {
                if std::mem::replace(&mut root_seen, true) {
                    return Err("--root given twice".into());
                }
                cli.root = PathBuf::from(args.next().ok_or("--root needs a value")?);
            }
            #[cfg(feature = "test-hooks")]
            "--front-uid" => cli.o.front_uid = num(&flag, args.next())?,
            #[cfg(feature = "test-hooks")]
            "--signer-uid" => cli.o.signer_uid = num(&flag, args.next())?,
            #[cfg(feature = "test-hooks")]
            "--admin-uid" => cli.o.admin_uid = num(&flag, args.next())?,
            #[cfg(feature = "test-hooks")]
            "--gid" => cli.o.gid = num(&flag, args.next())?,
            #[cfg(feature = "test-hooks")]
            "--tick-seconds" => cli.o.tick = Some(Duration::from_secs(num(&flag, args.next())?)),
            #[cfg(feature = "test-hooks")]
            "--idle-close-seconds" => {
                cli.o.idle_close = Some(Duration::from_secs(num(&flag, args.next())?));
            }
            #[cfg(feature = "test-hooks")]
            "--signer-wait-seconds" => {
                cli.o.signer_wait = Some(Duration::from_secs(num(&flag, args.next())?));
            }
            #[cfg(feature = "test-hooks")]
            "--port" => cli.o.port = Some(num(&flag, args.next())?),
            #[cfg(feature = "test-hooks")]
            "--conformance-autologin" => {
                cli.o.conformance.autologin = Some(id(&flag, args.next(), UserId::parse)?);
            }
            #[cfg(feature = "test-hooks")]
            "--conformance-pkce-waiver" => {
                let c = id(&flag, args.next(), ClientId::parse)?;
                cli.o.conformance.pkce_waiver.insert(c);
            }
            _ => return Err(format!("unknown argument `{flag}`")),
        }
    }
    Ok(cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn front(extra: &[&str]) -> Result<Cli, String> {
        parse(
            ["front".to_owned()]
                .into_iter()
                .chain(extra.iter().map(|s| (*s).to_owned())),
        )
    }

    /// The shims are flags of `test-hooks` builds only: a production binary exits 2 on them.
    #[cfg(not(feature = "test-hooks"))]
    #[test]
    fn flags_refused_without_test_hooks() {
        for flag in ["--conformance-autologin", "--conformance-pkce-waiver"] {
            let e = front(&[flag, "01jf0000000000000000000005"]).unwrap_err();
            assert_eq!(e, format!("unknown argument `{flag}`"));
        }
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn flags_parse_with_test_hooks() {
        let user = "01jf0000000000000000000005";
        let (c1, c2) = (
            "cl_01jf0000000000000000000001",
            "cl_01jf0000000000000000000002",
        );
        let cli = front(&[
            "--conformance-autologin",
            user,
            "--conformance-pkce-waiver",
            c1,
            "--conformance-pkce-waiver",
            c2,
        ])
        .unwrap();
        let c = cli.o.conformance;
        assert_eq!(c.autologin.unwrap().to_string(), user);
        assert_eq!(c.pkce_waiver.len(), 2);
        assert!(front(&["--conformance-autologin", "nope"]).is_err());
        assert!(front(&["--conformance-pkce-waiver"]).is_err());
    }
}

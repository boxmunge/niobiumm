//! Niobiumm passkey-only OIDC provider binary: one executable, three roles (spec §2.1).
//! The first argument selects the role; start order is signer, admin, front.
#![forbid(unsafe_code)]

// The fuzz-only entry points (`fuzz_api`) exist only under cfg(fuzzing); the shipped binary
// is never built with it.
#[cfg(fuzzing)]
compile_error!("niobiumm is never built under cfg(fuzzing)");

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

mod cli;
mod healthcheck;
mod heap;
mod mounts;
mod runtime;
mod shutdown;

use cli::{Cli, Mode, Role};
use nbm_types::NbmError;
use std::net::SocketAddr;
use std::process::ExitCode;

fn fail(role: &str, message: impl std::fmt::Display) -> ExitCode {
    eprintln!("{role}: {message}");
    ExitCode::from(1)
}

fn describe(e: &NbmError) -> String {
    format!("{} ({})", e.message, e.fix)
}

fn main() -> ExitCode {
    let cli = match cli::parse(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("niobiumm: {e}\n{}", cli::USAGE);
            return ExitCode::from(2);
        }
    };
    // Fixed thread counts per role, never the host's CPU count (runtime.rs).
    match runtime::build(cli.role, cli.mode) {
        Ok(rt) => {
            let code = rt.block_on(start(cli));
            // Store work still running (a long finalise step) is abandoned, not waited for:
            // what it did is kept and the next call goes on from it. Admin's stop budgets
            // (`shutdown_flush`) leave this 4 s inside docker's 30 s.
            rt.shutdown_timeout(std::time::Duration::from_secs(4));
            code
        }
        Err(e) => fail(cli.role.name(), e),
    }
}

async fn start(cli: Cli) -> ExitCode {
    let root = match std::fs::canonicalize(&cli.root) {
        Ok(r) => r,
        Err(e) => {
            return fail(
                "niobiumm",
                format!("cannot resolve --root {}: {e}", cli.root.display()),
            )
        }
    };
    let cli = Cli { root, ..cli };
    let name = cli.role.name();
    if cli.mode == Mode::Healthcheck {
        return match healthcheck::run(&cli).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(name, format!("unhealthy: {e}")),
        };
    }
    // The stop hook goes in before anything can wait, so a stop during start-up (front and
    // admin wait up to 30 s for the signer) ends the role with exit 0 rather than SIGKILL.
    let stop = match shutdown::on_signal(name) {
        Ok(s) => s,
        Err(e) => return fail(name, describe(&e)),
    };
    if let Err(e) = mounts::check(cli.role, &cli.root) {
        return fail(name, e);
    }
    if let Err(e) = heap::cap(cli.role) {
        return fail(name, describe(&e));
    }
    eprintln!(
        "{name}: mounts ok: {}",
        mounts::describe(cli.role, &cli.root)
    );
    // Every role returns Ok only after SIGTERM or SIGINT, having finished what was in flight.
    match serve(&cli, stop).await {
        Ok(()) => {
            eprintln!("{name}: stopped");
            ExitCode::SUCCESS
        }
        Err(e) => fail(name, describe(&e)),
    }
}

async fn serve(
    cli: &Cli,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), NbmError> {
    let o = &cli.o;
    match cli.role {
        Role::Signer => {
            let mut cfg = nbm_signer::SignerConfig::new(cli.root.clone(), o.front_uid, o.admin_uid);
            cfg.gid = o.gid;
            nbm_signer::run(cfg, stop).await
        }
        Role::Admin => {
            let mut cfg = nbm_admin::AdminConfig::new(cli.root.clone(), o.signer_uid);
            if let Some(t) = o.tick {
                cfg.tick = t;
            }
            if let Some(w) = o.signer_wait {
                cfg.signer_window = w;
            }
            if let Some(i) = o.idle_close {
                cfg.idle = i;
            }
            nbm_admin::run(cfg, stop).await
        }
        Role::Front => {
            let addr = match o.port {
                Some(port) => SocketAddr::from(([127, 0, 0, 1], port)),
                None => SocketAddr::from(([0, 0, 0, 0], nbm_front::PORT)),
            };
            let cfg = nbm_front::FrontConfig {
                root: cli.root.clone(),
                signer_uid: o.signer_uid,
                addr,
                signer_window: o.signer_wait.unwrap_or(nbm_front::SIGNER_WINDOW),
                idle_close: o.idle_close.unwrap_or(nbm_front::IDLE_CLOSE),
                clock: nbm_front::clock_from_env()?,
                #[cfg(feature = "test-hooks")]
                conformance: o.conformance.clone(),
            };
            // Every front log line, the `listening` line first, is JSON on stdout.
            let logger = cfg.stdout_logger();
            nbm_front::run(cfg, logger, stop).await
        }
    }
}

//! Each role's resource budget and its tokio runtime, built with fixed thread counts.
//!
//! Every thread is a task in the container's pids cgroup, so a runtime sized from the host's
//! CPU count (the `#[tokio::main]` default: a worker per CPU, up to 512 blocking threads)
//! fails to start under `pids_limit` on a large host. Here every count is fixed, and the
//! budget is held three ways: the `const` assertions below stop the build, and the tests
//! compare these numbers with `deploy/compose.yaml` and `contract/v2/resource-budget.json`.
//!
//! A role's threads: the main thread (which runs every task under a current-thread runtime),
//! `workers` runtime workers, and at most `max_blocking` blocking-pool threads, started on
//! demand and kept 10 s after their last job. The binary starts no other thread. A Docker
//! health check is a second process in the same cgroup, with its own [`HEALTHCHECK`] threads.
use crate::cli::{Mode, Role};
use tokio::runtime::{Builder, Runtime};

/// One process's thread counts.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Threads {
    /// Runtime worker threads. 0 means a current-thread runtime.
    pub workers: usize,
    /// The most blocking-pool threads at once.
    pub max_blocking: usize,
}

impl Threads {
    /// The most threads the process runs: main, workers and blocking pool.
    // Only ever applied to the small constants below; the `const` assertions evaluate it at
    // compile time, where an overflow is a build error.
    #[allow(clippy::arithmetic_side_effects)]
    pub(crate) const fn total(&self) -> usize {
        1 + self.workers + self.max_blocking
    }
}

/// One role's resource budget.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Budget {
    pub threads: Threads,
    /// The recommended container `pids_limit`.
    pub pids_limit: usize,
    /// The recommended container `mem_limit`, in MiB.
    pub mem_limit_mib: u64,
}

impl Budget {
    /// The smallest `pids_limit` that fits the role and one health check at once.
    #[allow(clippy::arithmetic_side_effects)] // as for `Threads::total`
    pub(crate) const fn min_pids_limit(&self) -> usize {
        self.threads.total() + HEALTHCHECK.total()
    }
}

/// Tasks the recommended `pids_limit` leaves free above the minimum, for a `docker exec` and
/// for a health check that overlaps a slow one.
pub(crate) const MARGIN: usize = 8;

/// `signer`: a current-thread runtime for a few local socket clients (front and admin). It
/// makes no blocking-pool call and opens no SQLite database; the pool's 2 threads are only
/// there because tokio needs at least one.
pub(crate) const SIGNER: Budget = Budget {
    threads: Threads {
        workers: 0,
        max_blocking: 2,
    },
    pids_limit: 16,
    mem_limit_mib: 32,
};

/// `admin`: a current-thread runtime for a few admin socket clients, the flusher and the tick.
/// SQLite runs on the store pool (`nbm_store::Pool`, 4 jobs at once). A finishing job frees
/// its permit just before its thread goes idle, so the next job can need a fresh thread: 8
/// covers 4 running and 4 winding down. Signer calls from a pool job wait on a blocking
/// thread (`Bridge`), inside the same 4.
pub(crate) const ADMIN: Budget = Budget {
    threads: Threads {
        workers: 0,
        max_blocking: 8,
    },
    pids_limit: 32,
    mem_limit_mib: 64,
};

/// `front`: a multi-thread runtime with 2 workers serves HTTP (spec §2.1). The blocking pool
/// runs the store pool (4 jobs at once, 8 threads as for admin), brand image reads and, in
/// containment-demo builds, the probes. 16 bounds them; beyond that jobs queue.
pub(crate) const FRONT: Budget = Budget {
    threads: Threads {
        workers: 2,
        max_blocking: 16,
    },
    pids_limit: 64,
    mem_limit_mib: 96,
};

/// `niobiumm healthcheck <role>`: a current-thread runtime that makes one connection.
pub(crate) const HEALTHCHECK: Threads = Threads {
    workers: 0,
    max_blocking: 1,
};

const _: () = assert!(SIGNER.min_pids_limit() + MARGIN <= SIGNER.pids_limit);
const _: () = assert!(ADMIN.min_pids_limit() + MARGIN <= ADMIN.pids_limit);
const _: () = assert!(FRONT.min_pids_limit() + MARGIN <= FRONT.pids_limit);

pub(crate) const fn budget(role: Role) -> &'static Budget {
    match role {
        Role::Signer => &SIGNER,
        Role::Admin => &ADMIN,
        Role::Front => &FRONT,
    }
}

/// Builds the runtime for `role` in `mode`.
///
/// # Errors
/// A message naming the role, the thread counts and the `pids_limit` they were sized for.
pub(crate) fn build(role: Role, mode: Mode) -> Result<Runtime, String> {
    let (what, b) = match mode {
        Mode::Run => ("", &budget(role).threads),
        Mode::Healthcheck => ("healthcheck ", &HEALTHCHECK),
    };
    let mut builder = if b.workers == 0 {
        Builder::new_current_thread()
    } else {
        let mut m = Builder::new_multi_thread();
        m.worker_threads(b.workers);
        m
    };
    builder.max_blocking_threads(b.max_blocking).enable_all();
    builder.build().map_err(|e| {
        format!(
            "cannot start the {what}runtime ({} worker threads, at most {} blocking threads; \
             {} needs a pids_limit of at least {}, {} recommended): {e}",
            b.workers,
            b.max_blocking,
            role.name(),
            budget(role).min_pids_limit(),
            budget(role).pids_limit,
        )
    })
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

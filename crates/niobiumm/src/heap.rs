//! Each role's SQLite heap limit, set once at start-up. The numbers live here, sized under
//! the container memory limits in `deploy/compose.yaml` (the test below holds them there).
use crate::cli::Role;
use nbm_types::NbmError;

const MIB: u64 = 1024 * 1024;

/// admin runs under `mem_limit: 64m`: 48 MiB for SQLite leaves 16 MiB for the binary, the
/// runtime and admin's own allocations.
const ADMIN: u64 = 48 * MIB;

/// front runs under `mem_limit: 96m`: 60 MiB for SQLite (realm stores and the cache) leaves
/// 36 MiB for the binary, the HTTP stack and request buffers. Front bounds the last two
/// itself (`nbm_front::http::serve::BOUNDED_BYTES`); the test below keeps room for both, and
/// headroom for what front does not count.
const FRONT: u64 = 60 * MIB;

/// What front's memory limit keeps free beyond everything counted: answers being built by
/// handlers, answers sent past the answer-byte budget, and allocator slack.
#[cfg(test)]
const FRONT_HEADROOM: u64 = 4 * MIB;

/// Caps SQLite's heap for `role`'s process, so a statement that would outgrow it fails
/// cleanly. The signer opens no SQLite database.
///
/// # Errors
/// `internal` when SQLite does not take the limit.
pub(crate) fn cap(role: Role) -> Result<(), NbmError> {
    match role {
        Role::Signer => Ok(()),
        Role::Admin => nbm_store::cap_heap(ADMIN),
        Role::Front => nbm_store::cap_heap(FRONT),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::arithmetic_side_effects
    )]
    use super::*;

    const COMPOSE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/compose.yaml"
    ));

    /// The `mem_limit` of `service` in the reference compose file, in bytes.
    fn mem_limit(service: &str) -> u64 {
        let (_, rest) = COMPOSE
            .split_once(&format!("\n  {service}:\n"))
            .expect("service");
        let (_, rest) = rest.split_once("mem_limit: ").expect("mem_limit");
        let value = rest.lines().next().unwrap().trim();
        let mib: u64 = value.strip_suffix('m').expect("in m").parse().unwrap();
        mib * MIB
    }

    /// Front's SQLite heap, what its connection, request and rate-count bounds allow, 8 MiB
    /// for the binary and runtime, and the headroom fit under its memory limit.
    #[test]
    fn front_bounds_fit_under_its_memory_limit() {
        let need = FRONT + nbm_front::http::serve::BOUNDED_BYTES + 8 * MIB + FRONT_HEADROOM;
        assert!(need <= mem_limit("front"), "front needs {need} bytes");
    }

    /// At least 16 MiB of each container's limit stays outside SQLite's heap.
    #[test]
    fn heap_limits_sit_under_the_container_limits() {
        for (service, cap) in [("admin", ADMIN), ("front", FRONT)] {
            let limit = mem_limit(service);
            assert!(
                cap + 16 * MIB <= limit,
                "{service}: SQLite heap {cap} leaves under 16 MiB of mem_limit {limit}"
            );
        }
    }
}

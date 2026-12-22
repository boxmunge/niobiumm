//! Configuration, registry and realm store caches.
pub mod config;
#[cfg(test)]
pub(crate) mod fixtures;
pub mod registry;
pub mod restore;
pub mod store;

/// Why a realm's configuration or the registry cannot be used. Every variant answers `503`; the
/// log line has already been written when it is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// The realm's configuration file does not parse or belongs to another realm.
    ConfigInvalid,
    /// The registry file does not parse, or the configuration files conflict with each other.
    RegistryInvalid,
    /// The registry and a realm's configuration disagree (the configuration wins, so the realm
    /// answers 503). Neither cache produces it: the router that cross-checks them does.
    Disagrees,
}

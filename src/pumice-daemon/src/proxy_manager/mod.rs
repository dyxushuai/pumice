//! Host-side per-sandbox egress proxy and zero-trust secret placeholder coordinator (ADR-0001).
//!
//! Real credentials are resolved strictly on the host from environment variables or host files into
//! zeroizing [`pumice_proxy::SecretValue`] buffers stored only in the host
//! [`pumice_proxy::SandboxRegistry`]. Guests receive only opaque
//! [`pumice_proxy::PlaceholderToken`] values and loopback/gateway `HTTP_PROXY` / `HTTPS_PROXY`
//! variables. On sandbox teardown or failure, the sandbox profile is atomically revoked from the
//! registry and its per-sandbox proxy listener is shut down.

mod hot_reload;
mod manager;
mod spec;
#[cfg(test)]
mod tests;

pub use manager::{DEFAULT_PROXY_BIND_ADDR, GUEST_LOOPBACK_PROXY_URL, ProxyManager};
pub use spec::{
    DEFAULT_MITM_CA_GUEST_PATH, MITM_CA_ENV_KEYS, NetworkRollbackSnapshot, ProxyRegistration,
    ProxyUpdateOutcome, ValidatedNetworkSpec,
};

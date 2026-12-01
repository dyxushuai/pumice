//! Host-side default-deny egress proxy and zero-trust secret placeholder injection engine for
//! Pumice (Path B-1, ADR-0001).
//!
//! # Architecture & Security Invariants
//!
//! - **Default-deny egress**: Empty [`EgressPolicy`] blocks all outbound traffic. Allowlists
//!   require explicit domains, subdomain wildcards (`*.example.com`), IPs, or CIDRs with explicit
//!   port filters. Bare `*` and `/0` rules are rejected.
//! - **No DNS exfiltration oracle**: Non-allowlisted hostnames are denied *before* DNS lookup.
//! - **SSRF & DNS-rebinding defense**: Every resolved IP is validated against loopback, RFC 1918,
//!   cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`), CGNAT, multicast,
//!   reserved/documentation ranges, and IPv4-embedded IPv6 encodings (`::ffff:`, NAT64, 6to4).
//!   Upstream TCP dials connect strictly to the pre-validated [`std::net::SocketAddr`]s.
//! - **Zero-trust secret injection**: Real credentials wrapped in [`SecretValue`] stay strictly in
//!   host memory (zeroized on drop, redacted in `Debug`). Guests only receive opaque
//!   [`PlaceholderToken`] values. The proxy substitutes placeholders in-flight strictly on
//!   per-secret allowlisted hosts (including transparent `Authorization: Basic` rewriting), blocks
//!   cross-host exfiltration attempts with `403 Forbidden`, and scrubs echoed real secrets from
//!   upstream HTTP responses before bytes return to the guest.

mod audit;
mod config;
mod error;
mod policy;
mod resolver;
mod sandbox;
mod secret;
mod server;
mod ssrf;
mod tls;

pub use audit::{
    AuditDecision, AuditEvent, AuditSink, MemoryAuditSink, MetricsSnapshot, TracingAuditSink,
};
pub use config::{
    ProxyFileConfig, ProxyLimits, ProxyRuntimeConfig, ProxyTlsFileConfig, SecretSource, SecretSpec,
    UpstreamTlsFileMode,
};
pub use error::{
    PolicyError, ProxyError, ResolveError, SecretError, SecretInjectionError, TlsError,
    ValidationError,
};
pub use policy::{
    AllowRule, ConnectMode, EgressPolicy, EgressPolicyBuilder, HostPattern, HttpCapabilityRule,
    IpNet, PolicyDecision, PortFilter, PrivateIpPolicy,
};
pub use resolver::{DnsResolver, StaticResolver, SystemResolver, resolve_and_validate};
pub use sandbox::{SandboxId, SandboxProfile, SandboxRegistry};
pub use secret::{
    GENERATED_PLACEHOLDER_PREFIX, InjectionReport, InjectionTargets, MIN_PLACEHOLDER_LEN,
    PlaceholderMismatchAction, PlaceholderToken, ScrubReport, SecretBinding, SecretValue,
    SecretVault, SecretVaultBuilder,
};
pub use server::{ProxyServer, ProxyServerBuilder, TcpProxyHandle, UnixProxyHandle};
pub use ssrf::{ForbiddenIpReason, classify_forbidden_ip};
pub use tls::{
    EphemeralMitmCa, MitmCaConfig, MitmCaInfo, MitmPolicy, ProxyTlsInspector, RootTrustPolicy,
    SandboxTlsPolicy, UpstreamTlsConfig, UpstreamTlsConfigBuilder, UpstreamTlsPolicy,
    UpstreamTlsPort, UpstreamTlsRule,
};

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<EgressPolicy>();
    assert_send_sync::<SecretVault>();
    assert_send_sync::<SandboxProfile>();
    assert_send_sync::<SandboxRegistry>();
    assert_send_sync::<ProxyServer>();
    assert_send_sync::<MemoryAuditSink>();
    assert_send_sync::<UpstreamTlsConfig>();
    assert_send_sync::<EphemeralMitmCa>();
    assert_send_sync::<ProxyTlsInspector>();
    assert_send_sync::<SandboxTlsPolicy>();
};

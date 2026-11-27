//! Default-deny egress policy, domain/wildcard matching, CIDR matching, and port filters.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::PolicyError;
use crate::ssrf::{
    ForbiddenIpReason, canonicalize_ip, classify_forbidden_ip, is_cloud_metadata_ip,
    is_loopback_canonical,
};

/// IPv4 or IPv6 CIDR block with canonical masked network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpNet {
    /// IPv4 network prefix (`0..=32`).
    V4 {
        /// Masked network address (`addr & mask`).
        network: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`0..=128`).
    V6 {
        /// Masked network address (`addr & mask`).
        network: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpNet {
    /// Construct a new IPv4 CIDR, masking host bits to zero.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCidr`] if `prefix_len > 32`.
    pub fn new_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, PolicyError> {
        if prefix_len > 32 {
            return Err(PolicyError::InvalidCidr {
                input: format!("{addr}/{prefix_len}"),
                reason: "IPv4 prefix length must be <= 32",
            });
        }
        let mask = ipv4_mask(prefix_len);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self::V4 {
            network,
            prefix_len,
        })
    }

    /// Construct a new IPv6 CIDR, masking host bits to zero.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCidr`] if `prefix_len > 128`.
    pub fn new_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, PolicyError> {
        if prefix_len > 128 {
            return Err(PolicyError::InvalidCidr {
                input: format!("{addr}/{prefix_len}"),
                reason: "IPv6 prefix length must be <= 128",
            });
        }
        let mask = ipv6_mask(prefix_len);
        let network = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self::V6 {
            network,
            prefix_len,
        })
    }

    /// Return `true` if `ip` (after IPv4-mapped canonicalization) falls inside this CIDR.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        match (self, canonical) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(*prefix_len)) == u32::from(*network),
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(*prefix_len)) == u128::from(*network),
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let Some((addr_str, prefix_str)) = trimmed.split_once('/') else {
            return Err(PolicyError::InvalidCidr {
                input: s.to_owned(),
                reason: "missing `/prefix` length",
            });
        };
        let prefix_len: u8 = prefix_str.parse().map_err(|_| PolicyError::InvalidCidr {
            input: s.to_owned(),
            reason: "prefix length is not a valid unsigned integer",
        })?;
        let addr: IpAddr = addr_str.parse().map_err(|_| PolicyError::InvalidCidr {
            input: s.to_owned(),
            reason: "invalid IP address before `/`",
        })?;
        match addr {
            IpAddr::V4(v4) => Self::new_v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::new_v6(v6, prefix_len),
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// Host matching pattern in an egress or per-secret allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Exact ASCII lowercase hostname (e.g. `api.openai.com`).
    ExactDomain(String),
    /// Subdomain wildcard (e.g. `*.github.com` matches `api.github.com` and `a.b.github.com`,
    /// but does NOT match the apex `github.com`).
    WildcardSubdomain(String),
    /// Exact IP address (canonicalized: `::ffff:a.b.c.d` becomes `a.b.c.d`).
    Ip(IpAddr),
    /// IPv4 or IPv6 CIDR block (e.g. `93.184.216.0/24`).
    Cidr(IpNet),
}

impl HostPattern {
    /// Return `true` if `host` (normalized domain or IP literal) matches this pattern.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        let Ok(normalized) = normalize_host(host) else {
            return false;
        };
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return self.matches_ip(ip);
        }
        match self {
            Self::ExactDomain(domain) => normalized == *domain,
            Self::WildcardSubdomain(suffix) => {
                normalized.len() > suffix.len() + 1
                    && normalized.ends_with(suffix.as_str())
                    && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.'
            }
            Self::Ip(_) | Self::Cidr(_) => false,
        }
    }

    /// Return `true` if `ip` matches an explicit [`HostPattern::Ip`] or [`HostPattern::Cidr`].
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        match self {
            Self::Ip(allowed) => canonical == *allowed,
            Self::Cidr(net) => net.contains(canonical),
            Self::ExactDomain(_) | Self::WildcardSubdomain(_) => false,
        }
    }
}

impl FromStr for HostPattern {
    type Err = PolicyError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "host pattern cannot be empty",
            });
        }
        if trimmed == "*" {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "bare `*` wildcard is forbidden under default-deny policy",
            });
        }

        // Bracketed IPv6 literal or bracketed IPv6 CIDR (RFC 3986 brackets apply only to IPv6)
        if trimmed.starts_with('[') || trimmed.ends_with(']') {
            let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return Err(PolicyError::InvalidHostPattern {
                    input: raw.to_owned(),
                    reason: "mismatched `[` / `]` brackets in host pattern",
                });
            };
            if inner.contains('/') {
                let net: IpNet = inner.parse()?;
                return match net {
                    IpNet::V6 { prefix_len: 0, .. } => Err(PolicyError::InvalidCidr {
                        input: raw.to_owned(),
                        reason: "`/0` global CIDR is forbidden under default-deny policy",
                    }),
                    IpNet::V6 { .. } => Ok(Self::Cidr(net)),
                    IpNet::V4 { .. } => Err(PolicyError::InvalidHostPattern {
                        input: raw.to_owned(),
                        reason: "square brackets are only valid for IPv6 literals or CIDRs",
                    }),
                };
            }
            let v6: Ipv6Addr = inner.parse().map_err(|_| PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "square brackets must contain a valid IPv6 address or CIDR",
            })?;
            return Ok(Self::Ip(canonicalize_ip(IpAddr::V6(v6))));
        }

        // CIDR pattern
        if trimmed.contains('/') {
            let net: IpNet = trimmed.parse()?;
            if matches!(
                net,
                IpNet::V4 { prefix_len: 0, .. } | IpNet::V6 { prefix_len: 0, .. }
            ) {
                return Err(PolicyError::InvalidCidr {
                    input: raw.to_owned(),
                    reason: "`/0` global CIDR is forbidden under default-deny policy",
                });
            }
            return Ok(Self::Cidr(net));
        }

        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Ip(canonicalize_ip(ip)));
        }

        // Wildcard subdomain (`*.example.com`)
        if let Some(rest) = trimmed.strip_prefix("*.") {
            if rest.contains('*') {
                return Err(PolicyError::InvalidHostPattern {
                    input: raw.to_owned(),
                    reason: "only a single leading `*.` wildcard is permitted",
                });
            }
            let normalized = validate_domain_name(rest, raw)?;
            if !normalized.contains('.') {
                return Err(PolicyError::InvalidHostPattern {
                    input: raw.to_owned(),
                    reason: "wildcard pattern must include at least a second-level domain",
                });
            }
            return Ok(Self::WildcardSubdomain(normalized));
        }

        if trimmed.contains('*') {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "wildcards are only valid as a leading `*.` subdomain prefix",
            });
        }

        let normalized = validate_domain_name(trimmed, raw)?;
        Ok(Self::ExactDomain(normalized))
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExactDomain(d) => f.write_str(d),
            Self::WildcardSubdomain(suffix) => write!(f, "*.{suffix}"),
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Cidr(net) => write!(f, "{net}"),
        }
    }
}

impl Serialize for HostPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HostPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Normalize a request host (stripping optional IPv6 brackets and trailing DNS dot, lowercasing
/// ASCII) and reject malformed hosts (userinfo, path separators, whitespace, control bytes, zone
/// IDs).
///
/// # Errors
/// Returns [`PolicyError::InvalidHostPattern`] if the host is empty or syntactically invalid.
pub fn normalize_host(raw: &str) -> Result<String, PolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::InvalidHostPattern {
            input: raw.to_owned(),
            reason: "host cannot be empty",
        });
    }

    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.contains('%') {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "IPv6 zone identifiers are not permitted",
            });
        }
        let ip: Ipv6Addr = inner.parse().map_err(|_| PolicyError::InvalidHostPattern {
            input: raw.to_owned(),
            reason: "invalid bracketed IPv6 address",
        })?;
        return Ok(canonicalize_ip(IpAddr::V6(ip)).to_string());
    }

    if trimmed.contains('%') {
        return Err(PolicyError::InvalidHostPattern {
            input: raw.to_owned(),
            reason: "IPv6 zone identifiers are not permitted",
        });
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(canonicalize_ip(ip).to_string());
    }

    validate_domain_name(trimmed, raw)
}

fn validate_domain_name(candidate: &str, original: &str) -> Result<String, PolicyError> {
    if !candidate.is_ascii() {
        return Err(PolicyError::InvalidHostPattern {
            input: original.to_owned(),
            reason: "non-ASCII hostnames must be punycode-encoded",
        });
    }

    // Strip at most one trailing FQDN dot.
    let without_trailing = candidate.strip_suffix('.').unwrap_or(candidate);
    if without_trailing.is_empty() || without_trailing.len() > 253 {
        return Err(PolicyError::InvalidHostPattern {
            input: original.to_owned(),
            reason: "hostname length out of bounds (1..=253)",
        });
    }

    for label in without_trailing.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(PolicyError::InvalidHostPattern {
                input: original.to_owned(),
                reason: "empty or overlong DNS label",
            });
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(PolicyError::InvalidHostPattern {
                input: original.to_owned(),
                reason: "DNS label cannot start or end with `-`",
            });
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(PolicyError::InvalidHostPattern {
                input: original.to_owned(),
                reason: "DNS label contains disallowed character",
            });
        }
    }

    Ok(without_trailing.to_ascii_lowercase())
}

/// Allowed destination ports for an [`AllowRule`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PortFilter {
    /// Standard HTTP and HTTPS ports (`80` and `443`).
    #[default]
    DefaultWeb,
    /// One specific non-zero port.
    Exact(u16),
    /// Explicit set of allowed non-zero ports.
    Set(BTreeSet<u16>),
    /// Any non-zero port (`1..=65535`).
    Any,
}

impl PortFilter {
    /// Construct a [`PortFilter::Exact`] after validating `port != 0`.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidPort`] if `port == 0`.
    pub fn exact(port: u16) -> Result<Self, PolicyError> {
        if port == 0 {
            return Err(PolicyError::InvalidPort {
                input: "0".to_owned(),
                reason: "port 0 is not valid",
            });
        }
        Ok(Self::Exact(port))
    }

    /// Construct a [`PortFilter::Set`] from an iterator of non-zero ports.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidPort`] if empty or contains port 0.
    pub fn from_ports(ports: impl IntoIterator<Item = u16>) -> Result<Self, PolicyError> {
        let set: BTreeSet<u16> = ports.into_iter().collect();
        if set.is_empty() {
            return Err(PolicyError::InvalidPort {
                input: String::new(),
                reason: "port set cannot be empty",
            });
        }
        if set.contains(&0) {
            return Err(PolicyError::InvalidPort {
                input: "0".to_owned(),
                reason: "port 0 is not valid",
            });
        }
        Ok(Self::Set(set))
    }

    /// Return `true` if `port` is permitted by this filter.
    #[must_use]
    pub fn allows(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self {
            Self::DefaultWeb => matches!(port, 80 | 443),
            Self::Exact(p) => *p == port,
            Self::Set(set) => set.contains(&port),
            Self::Any => true,
        }
    }
}

/// Single allowlist rule pairing a [`HostPattern`] with a [`PortFilter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    /// Allowed host or CIDR pattern.
    pub pattern: HostPattern,
    /// Allowed destination port(s).
    pub ports: PortFilter,
}

impl AllowRule {
    /// Create a rule allowing `pattern` on default web ports (`80`, `443`).
    #[must_use]
    pub fn new(pattern: HostPattern) -> Self {
        Self {
            pattern,
            ports: PortFilter::DefaultWeb,
        }
    }

    /// Create a rule allowing `pattern` on explicit `ports`.
    #[must_use]
    pub fn with_ports(pattern: HostPattern, ports: PortFilter) -> Self {
        Self { pattern, ports }
    }

    /// Parse a compact allowlist spec such as `"api.openai.com"`, `"*.github.com:443"`,
    /// `"93.184.216.0/24"`, `"[2606:4700:4700::1111]:443"`, or `"api.example.com:*"`.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if the host, CIDR, or port portion is invalid.
    pub fn parse_spec(spec: &str) -> Result<Self, PolicyError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidHostPattern {
                input: spec.to_owned(),
                reason: "allow rule spec cannot be empty",
            });
        }

        // Bracketed IPv6 with optional `:port`
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((ip_part, after)) = rest.split_once(']') else {
                return Err(PolicyError::InvalidHostPattern {
                    input: spec.to_owned(),
                    reason: "unclosed `[` in IPv6 host spec",
                });
            };
            let pattern: HostPattern = format!("[{ip_part}]").parse()?;
            if after.is_empty() {
                return Ok(Self::new(pattern));
            }
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(PolicyError::InvalidPort {
                    input: spec.to_owned(),
                    reason: "expected `:port` after bracketed IPv6 address",
                });
            };
            let ports = parse_port_spec(port_str)?;
            return Ok(Self::with_ports(pattern, ports));
        }

        // Bare IPv6 address or IPv6 CIDR (contains multiple colons)
        if trimmed.matches(':').count() > 1 {
            let pattern: HostPattern = trimmed.parse()?;
            return Ok(Self::new(pattern));
        }

        // Domain, IPv4, or IPv4 CIDR with optional `:port`
        if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
            let pattern: HostPattern = host_part.parse()?;
            let ports = parse_port_spec(port_part)?;
            return Ok(Self::with_ports(pattern, ports));
        }

        let pattern: HostPattern = trimmed.parse()?;
        Ok(Self::new(pattern))
    }

    /// Return `true` if this rule permits `host` on `port`.
    #[must_use]
    pub fn matches_host_and_port(&self, host: &str, port: u16) -> bool {
        self.ports.allows(port) && self.pattern.matches_host(host)
    }

    /// Return `true` if this rule explicitly matches `ip` (via [`HostPattern::Ip`] or
    /// [`HostPattern::Cidr`]) and `port`.
    #[must_use]
    pub fn matches_explicit_ip_and_port(&self, ip: IpAddr, port: u16) -> bool {
        self.ports.allows(port) && self.pattern.matches_ip(ip)
    }
}

fn parse_port_spec(spec: &str) -> Result<PortFilter, PolicyError> {
    if spec == "*" {
        return Ok(PortFilter::Any);
    }
    let port: u16 = spec.parse().map_err(|_| PolicyError::InvalidPort {
        input: spec.to_owned(),
        reason: "port must be 1..=65535 or `*`",
    })?;
    PortFilter::exact(port)
}

/// Controls how private, loopback, link-local, and reserved IPs are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PrivateIpPolicy {
    /// Block all non-globally-routable IPs (loopback, RFC 1918, metadata, CGNAT, reserved),
    /// even if an allowlist rule mentions them. Recommended production default.
    #[default]
    BlockAll,
    /// Allow loopback (`127.0.0.0/8`, `::1`) when matched by an allowlist rule (for local test
    /// harnesses or local inference servers), while still blocking RFC 1918, cloud metadata,
    /// CGNAT, and all other non-public ranges.
    AllowLoopbackOnly,
    /// Allow a non-public IP only when explicitly matched by an `Ip` or `Cidr` allowlist rule.
    /// Cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) remain blocked
    /// unless matched by an exact `/32` or `/128` or exact `Ip` rule. Domain-resolved private IPs
    /// remain blocked to prevent DNS rebinding.
    AllowExplicitCidrs,
}

/// Controls whether HTTP `CONNECT` tunneling is permitted for allowlisted targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectMode {
    /// Allow `CONNECT` tunnels to targets permitted by the egress policy.
    #[default]
    Allowed,
    /// Reject all `CONNECT` tunneling requests.
    Denied,
}

/// Outcome of evaluating an egress request against [`EgressPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Request is permitted by policy.
    Allow,
    /// Request is denied because no allowlist rule matched or tunneling is disabled.
    DenyPolicy {
        /// Human-readable reason for the denial.
        reason: &'static str,
    },
    /// Request is denied because the target or resolved IP fell into a forbidden range.
    DenySsrf {
        /// Blocked IP address.
        ip: IpAddr,
        /// Reason the IP was blocked.
        reason: ForbiddenIpReason,
    },
}

/// Default-deny outbound egress policy for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    rules: Vec<AllowRule>,
    private_ip_policy: PrivateIpPolicy,
    connect_mode: ConnectMode,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl EgressPolicy {
    /// Create a strict default-deny policy that permits zero outbound destinations.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            rules: Vec::new(),
            private_ip_policy: PrivateIpPolicy::BlockAll,
            connect_mode: ConnectMode::Allowed,
        }
    }

    /// Start building an [`EgressPolicy`].
    #[must_use]
    pub fn builder() -> EgressPolicyBuilder {
        EgressPolicyBuilder::default()
    }

    /// Return the configured allowlist rules.
    #[must_use]
    pub fn rules(&self) -> &[AllowRule] {
        &self.rules
    }

    /// Return the configured [`PrivateIpPolicy`].
    #[must_use]
    pub fn private_ip_policy(&self) -> PrivateIpPolicy {
        self.private_ip_policy
    }

    /// Return the configured [`ConnectMode`].
    #[must_use]
    pub fn connect_mode(&self) -> ConnectMode {
        self.connect_mode
    }

    /// Evaluate a requested host and port BEFORE performing DNS resolution.
    ///
    /// Denying non-allowlisted domains here prevents compromised guests from using the proxy as a
    /// DNS exfiltration oracle.
    #[must_use]
    pub fn evaluate_host(&self, host: &str, port: u16) -> PolicyDecision {
        let Ok(normalized) = normalize_host(host) else {
            return PolicyDecision::DenyPolicy {
                reason: "malformed destination host",
            };
        };
        if port == 0 {
            return PolicyDecision::DenyPolicy {
                reason: "destination port 0 is forbidden",
            };
        }

        let matched = self
            .rules
            .iter()
            .any(|rule| rule.matches_host_and_port(&normalized, port));
        if !matched {
            return PolicyDecision::DenyPolicy {
                reason: "host or port not in allowlist",
            };
        }

        // If the destination is already an IP literal, run the SSRF check immediately.
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return self.evaluate_resolved_ip(&normalized, ip, port);
        }

        PolicyDecision::Allow
    }

    /// Evaluate a resolved IP address for a previously allowlisted `host` and `port`.
    #[must_use]
    pub fn evaluate_resolved_ip(&self, host: &str, ip: IpAddr, port: u16) -> PolicyDecision {
        let canonical = canonicalize_ip(ip);
        let Some(reason) = classify_forbidden_ip(canonical) else {
            return PolicyDecision::Allow;
        };

        match self.private_ip_policy {
            PrivateIpPolicy::BlockAll => PolicyDecision::DenySsrf {
                ip: canonical,
                reason,
            },
            PrivateIpPolicy::AllowLoopbackOnly => {
                if is_loopback_canonical(canonical) && !is_cloud_metadata_ip(canonical) {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::DenySsrf {
                        ip: canonical,
                        reason,
                    }
                }
            }
            PrivateIpPolicy::AllowExplicitCidrs => {
                // Prevent DNS rebinding: only direct IP literals matching `canonical` may reach
                // explicitly allowlisted private CIDRs. Domain-resolved private IPs stay blocked.
                let host_is_matching_ip = normalize_host(host)
                    .ok()
                    .and_then(|h| h.parse::<IpAddr>().ok())
                    .map(canonicalize_ip)
                    == Some(canonical);
                if !host_is_matching_ip {
                    return PolicyDecision::DenySsrf {
                        ip: canonical,
                        reason,
                    };
                }

                // Cloud metadata endpoints (including IPv4-embedded IPv6 forms) require an exact
                // host-IP or /32 (/128) match.
                let explicitly_matched = self.rules.iter().any(|rule| {
                    if !rule.matches_explicit_ip_and_port(canonical, port) {
                        return false;
                    }
                    if is_cloud_metadata_ip(canonical) {
                        matches!(
                            rule.pattern,
                            HostPattern::Ip(_)
                                | HostPattern::Cidr(IpNet::V4 { prefix_len: 32, .. })
                                | HostPattern::Cidr(IpNet::V6 {
                                    prefix_len: 128,
                                    ..
                                })
                        )
                    } else {
                        true
                    }
                });
                if explicitly_matched {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::DenySsrf {
                        ip: canonical,
                        reason,
                    }
                }
            }
        }
    }
}

/// Builder for [`EgressPolicy`].
#[derive(Debug, Default)]
pub struct EgressPolicyBuilder {
    rules: Vec<AllowRule>,
    private_ip_policy: PrivateIpPolicy,
    connect_mode: ConnectMode,
}

impl EgressPolicyBuilder {
    /// Add a pre-constructed [`AllowRule`].
    pub fn allow_rule(&mut self, rule: AllowRule) -> &mut Self {
        self.rules.push(rule);
        self
    }

    /// Parse and add a compact allowlist spec (e.g. `"api.openai.com"`, `"*.github.com:443"`,
    /// `"93.184.216.0/24"`).
    ///
    /// # Errors
    /// Returns [`PolicyError`] if `spec` is invalid.
    pub fn allow_spec(&mut self, spec: &str) -> Result<&mut Self, PolicyError> {
        self.rules.push(AllowRule::parse_spec(spec)?);
        Ok(self)
    }

    /// Parse and add multiple compact allowlist specs.
    ///
    /// # Errors
    /// Returns [`PolicyError`] on the first invalid spec.
    pub fn allow_specs<I, S>(&mut self, specs: I) -> Result<&mut Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in specs {
            self.allow_spec(spec.as_ref())?;
        }
        Ok(self)
    }

    /// Configure how private/loopback/metadata IPs are handled.
    pub fn private_ip_policy(&mut self, policy: PrivateIpPolicy) -> &mut Self {
        self.private_ip_policy = policy;
        self
    }

    /// Configure whether HTTP `CONNECT` tunneling is allowed.
    pub fn connect_mode(&mut self, mode: ConnectMode) -> &mut Self {
        self.connect_mode = mode;
        self
    }

    /// Finalize the [`EgressPolicy`].
    #[must_use]
    pub fn build(&self) -> EgressPolicy {
        EgressPolicy {
            rules: self.rules.clone(),
            private_ip_policy: self.private_ip_policy,
            connect_mode: self.connect_mode,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_denies_everything() {
        let policy = EgressPolicy::deny_all();
        assert!(matches!(
            policy.evaluate_host("api.openai.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("1.1.1.1", 80),
            PolicyDecision::DenyPolicy { .. }
        ));
    }

    #[test]
    fn exact_and_wildcard_domain_matching_is_case_insensitive_and_strict() {
        let mut builder = EgressPolicy::builder();
        builder
            .allow_spec("API.OpenAI.com")
            .expect("valid exact domain")
            .allow_spec("*.github.com:443")
            .expect("valid wildcard");
        let policy = builder.build();

        assert_eq!(
            policy.evaluate_host("api.openai.com", 443),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate_host("API.OPENAI.COM.", 80),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_host("api.openai.com", 8443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("sub.api.openai.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));

        // Wildcard matches subdomains on port 443 only, never apex or suffix-spoofed domains.
        assert_eq!(
            policy.evaluate_host("api.github.com", 443),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate_host("uploads.api.github.com", 443),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_host("github.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("evilgithub.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("api.github.com", 80),
            PolicyDecision::DenyPolicy { .. }
        ));
    }

    #[test]
    fn rejects_global_wildcards_and_malformed_patterns() {
        for bad in [
            "",
            "*",
            "*.com",
            "*.*.example.com",
            "foo.*.example.com",
            "0.0.0.0/0",
            "::/0",
            "bad..host.com",
            "-leading.com",
            "trailing-.com",
            "user@api.openai.com",
            "api.openai.com/path",
            "fe80::1%eth0",
            "api.openai.com:0",
        ] {
            assert!(
                AllowRule::parse_spec(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn cidr_and_private_ip_policies_enforce_ssrf_boundaries() {
        let mut strict = EgressPolicy::builder();
        strict
            .allow_spec("93.184.216.0/24:443")
            .expect("valid CIDR")
            .allow_spec("127.0.0.1:8080")
            .expect("valid loopback spec");
        let strict_policy = strict.build();

        assert_eq!(
            strict_policy.evaluate_host("93.184.216.34", 443),
            PolicyDecision::Allow
        );
        // Even if 127.0.0.1 was added to allowlist, default BlockAll still blocks it!
        assert!(matches!(
            strict_policy.evaluate_host("127.0.0.1", 8080),
            PolicyDecision::DenySsrf {
                reason: ForbiddenIpReason::Loopback,
                ..
            }
        ));
        // IPv4-mapped IPv6 bypass is canonicalized and blocked.
        assert!(matches!(
            strict_policy.evaluate_host("[::ffff:127.0.0.1]", 8080),
            PolicyDecision::DenySsrf {
                reason: ForbiddenIpReason::Loopback,
                ..
            }
        ));

        // Explicit CIDR mode permits explicitly listed 10.0.0.0/8, still blocks metadata and
        // domain-resolved private IPs.
        let mut explicit = EgressPolicy::builder();
        explicit
            .allow_spec("10.10.0.0/16:8080")
            .expect("valid private CIDR")
            .allow_spec("internal.example.com:8080")
            .expect("valid domain")
            .private_ip_policy(PrivateIpPolicy::AllowExplicitCidrs);
        let explicit_policy = explicit.build();

        assert_eq!(
            explicit_policy.evaluate_host("10.10.1.5", 8080),
            PolicyDecision::Allow
        );
        assert!(matches!(
            explicit_policy.evaluate_resolved_ip(
                "internal.example.com",
                "169.254.169.254".parse().expect("valid IP"),
                8080
            ),
            PolicyDecision::DenySsrf {
                reason: ForbiddenIpReason::LinkLocalOrMetadata,
                ..
            }
        ));
    }
}

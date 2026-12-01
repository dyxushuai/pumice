//! SSRF and private/non-global IP classification guards.
//!
//! Blocks loopback, RFC 1918 private networks, cloud metadata endpoints (IPv4 and IPv6),
//! link-local, CGNAT, multicast, unspecified, broadcast, documentation/reserved ranges, and
//! IPv4-embedded IPv6 encodings (IPv4-mapped `::ffff:0:0/96`, IPv4-compatible `::/96`,
//! NAT64 `64:ff9b::/96`, and 6to4 `2002::/16`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Classification explaining why an IP address is considered non-public / forbidden for outbound
/// sandbox egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ForbiddenIpReason {
    /// Loopback address (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback).
    Loopback,
    /// RFC 1918 private IPv4 (`10/8`, `172.16/12`, `192.168/16`) or IPv6 ULA (`fc00::/7`).
    PrivateNetwork,
    /// Link-local or cloud metadata range (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`).
    LinkLocalOrMetadata,
    /// Shared address space / CGNAT (`100.64.0.0/10`, including Alibaba Cloud IMDS
    /// `100.100.100.200`).
    SharedCgnat,
    /// Unspecified / "this network" address (`0.0.0.0/8`, `::`).
    Unspecified,
    /// Limited broadcast address (`255.255.255.255`).
    Broadcast,
    /// Multicast address (`224.0.0.0/4`, `ff00::/8`).
    Multicast,
    /// Reserved, benchmarking, documentation, discard, Teredo, or local NAT64 range.
    ReservedOrDocumentation,
}

impl fmt::Display for ForbiddenIpReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Loopback => "loopback address",
            Self::PrivateNetwork => "private network address",
            Self::LinkLocalOrMetadata => "link-local or cloud metadata address",
            Self::SharedCgnat => "shared CGNAT address space",
            Self::Unspecified => "unspecified network address",
            Self::Broadcast => "broadcast address",
            Self::Multicast => "multicast address",
            Self::ReservedOrDocumentation => "reserved or documentation address",
        };
        f.write_str(label)
    }
}

/// Canonicalize an [`IpAddr`], unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into its IPv4 form.
#[must_use]
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Return `true` if `ip` is a loopback address (`127.0.0.0/8`, `::1`, or `::ffff:127.0.0.0/104`).
#[must_use]
pub(crate) fn is_loopback_canonical(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_ipv4_cloud_metadata(v4: Ipv4Addr) -> bool {
    v4 == Ipv4Addr::new(169, 254, 169, 254)
        || v4 == Ipv4Addr::new(169, 254, 170, 2)
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
}

/// Extract an embedded IPv4 address from IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`,
/// excluding `::` and `::1`), IPv4-translated (`::ffff:0:0:0/96`), NAT64 well-known
/// (`64:ff9b::/96`), or 6to4 (`2002::/16`) IPv6 representations.
fn extract_embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let seg = ip.segments();
    if seg[0..6] == [0, 0, 0, 0, 0, 0] && !ip.is_unspecified() && !ip.is_loopback() {
        return Some(Ipv4Addr::from(
            ((u32::from(seg[6])) << 16) | u32::from(seg[7]),
        ));
    }
    if seg[0..6] == [0, 0, 0, 0, 0xffff, 0] || seg[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::from(
            ((u32::from(seg[6])) << 16) | u32::from(seg[7]),
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::from(
            ((u32::from(seg[1])) << 16) | u32::from(seg[2]),
        ));
    }
    None
}

/// Return `true` if `ip` is a known cloud instance metadata endpoint (`169.254.169.254`,
/// `169.254.170.2`, `100.100.100.200`, AWS IPv6 IMDS `fd00:ec2::254`, or an IPv4-embedded IPv6
/// representation of any of those endpoints such as `::ffff:`, NAT64, or 6to4).
#[must_use]
pub(crate) fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => is_ipv4_cloud_metadata(v4),
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || extract_embedded_ipv4(v6).is_some_and(is_ipv4_cloud_metadata)
        }
    }
}

/// Inspect an [`IpAddr`] and return `Some(reason)` if it falls into any private, loopback,
/// link-local, metadata, multicast, or otherwise non-globally-routable range.
///
/// Returns `None` only for globally routable unicast addresses.
#[must_use]
pub fn classify_forbidden_ip(ip: IpAddr) -> Option<ForbiddenIpReason> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> Option<ForbiddenIpReason> {
    let [a, b, c, _d] = ip.octets();

    // 0.0.0.0/8 ("this host on this network", RFC 1122)
    if a == 0 {
        return Some(ForbiddenIpReason::Unspecified);
    }
    // 127.0.0.0/8 loopback
    if a == 127 {
        return Some(ForbiddenIpReason::Loopback);
    }
    // 169.254.0.0/16 link-local & cloud IMDS (169.254.169.254)
    if a == 169 && b == 254 {
        return Some(ForbiddenIpReason::LinkLocalOrMetadata);
    }
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918)
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return Some(ForbiddenIpReason::PrivateNetwork);
    }
    // 100.64.0.0/10 shared address space / CGNAT (RFC 6598; includes Alibaba IMDS 100.100.100.200)
    if a == 100 && (64..=127).contains(&b) {
        return Some(ForbiddenIpReason::SharedCgnat);
    }
    // 255.255.255.255 limited broadcast
    if ip.is_broadcast() {
        return Some(ForbiddenIpReason::Broadcast);
    }
    // 224.0.0.0/4 multicast
    if ip.is_multicast() {
        return Some(ForbiddenIpReason::Multicast);
    }
    // IETF protocol assignments (192.0.0.0/24), TEST-NET-1 (192.0.2.0/24),
    // benchmarking (198.18.0.0/15), TEST-NET-2 (198.51.100.0/24),
    // TEST-NET-3 (203.0.113.0/24), reserved/future use (240.0.0.0/4).
    if (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240
    {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    None
}

fn classify_v6(ip: Ipv6Addr) -> Option<ForbiddenIpReason> {
    if ip.is_unspecified() {
        return Some(ForbiddenIpReason::Unspecified);
    }
    if ip.is_loopback() {
        return Some(ForbiddenIpReason::Loopback);
    }
    if ip.is_multicast() {
        return Some(ForbiddenIpReason::Multicast);
    }

    // AWS IPv6 IMDS (fd00:ec2::254) classified explicitly as metadata before ULA.
    if is_cloud_metadata_ip(IpAddr::V6(ip)) {
        return Some(ForbiddenIpReason::LinkLocalOrMetadata);
    }

    // IPv4-mapped IPv6 (::ffff:0:0/96): inspect embedded IPv4.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }

    let seg = ip.segments();

    // Deprecated IPv4-compatible IPv6 (::/96, excluding :: and ::1 handled above).
    if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
        return classify_v4(embedded).or(Some(ForbiddenIpReason::ReservedOrDocumentation));
    }

    // IPv4-translated (::ffff:0:0:0/96, RFC 2765).
    if seg[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
        return classify_v4(embedded).or(Some(ForbiddenIpReason::ReservedOrDocumentation));
    }

    // NAT64 well-known prefix (64:ff9b::/96, RFC 6052): inspect embedded IPv4.
    if seg[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((u32::from(seg[6])) << 16) | u32::from(seg[7]));
        return classify_v4(embedded);
    }

    // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215).
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    // 6to4 prefix (2002::/16, RFC 3056): inspect embedded IPv4 in segments 1..=2.
    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::from(((u32::from(seg[1])) << 16) | u32::from(seg[2]));
        if let Some(reason) = classify_v4(embedded) {
            return Some(reason);
        }
    }

    // Link-local unicast (fe80::/10) and deprecated site-local (fec0::/10).
    if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
        return Some(ForbiddenIpReason::LinkLocalOrMetadata);
    }

    // Unique local address (fc00::/7).
    if (seg[0] & 0xfe00) == 0xfc00 {
        return Some(ForbiddenIpReason::PrivateNetwork);
    }

    // Discard-only (0100::/64, RFC 6666).
    if seg[0..4] == [0x0100, 0, 0, 0] {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    // Documentation (2001:db8::/32) and Teredo tunneling (2001::/32).
    if seg[0] == 0x2001 && (seg[1] == 0x0db8 || seg[1] == 0x0000) {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    // Only global unicast (2000::/3) is considered publicly routable.
    if (seg[0] & 0xe000) != 0x2000 {
        return Some(ForbiddenIpReason::ReservedOrDocumentation);
    }

    None
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use super::*;

    fn ip(s: &str) -> IpAddr {
        IpAddr::from_str(s).expect("valid test IP literal")
    }

    #[test]
    fn public_ips_are_allowed() {
        for addr in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "140.82.121.4",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2606:4700:4700::1111",
        ] {
            assert_eq!(
                classify_forbidden_ip(ip(addr)),
                None,
                "public IP {addr} should be allowed"
            );
        }
    }

    #[test]
    fn ipv4_private_loopback_metadata_and_reserved_are_blocked() {
        let cases = [
            ("0.0.0.0", ForbiddenIpReason::Unspecified),
            ("0.1.2.3", ForbiddenIpReason::Unspecified),
            ("127.0.0.1", ForbiddenIpReason::Loopback),
            ("127.255.255.254", ForbiddenIpReason::Loopback),
            ("10.0.0.1", ForbiddenIpReason::PrivateNetwork),
            ("172.16.0.1", ForbiddenIpReason::PrivateNetwork),
            ("172.31.255.254", ForbiddenIpReason::PrivateNetwork),
            ("192.168.1.1", ForbiddenIpReason::PrivateNetwork),
            ("169.254.169.254", ForbiddenIpReason::LinkLocalOrMetadata),
            ("169.254.0.1", ForbiddenIpReason::LinkLocalOrMetadata),
            ("100.64.0.1", ForbiddenIpReason::SharedCgnat),
            ("100.100.100.200", ForbiddenIpReason::SharedCgnat),
            ("224.0.0.1", ForbiddenIpReason::Multicast),
            ("255.255.255.255", ForbiddenIpReason::Broadcast),
            ("192.0.2.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("198.18.0.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("198.51.100.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("203.0.113.1", ForbiddenIpReason::ReservedOrDocumentation),
            ("240.0.0.1", ForbiddenIpReason::ReservedOrDocumentation),
        ];

        for (addr, expected) in cases {
            assert_eq!(
                classify_forbidden_ip(ip(addr)),
                Some(expected),
                "IPv4 address {addr}"
            );
        }

        // Adjacent non-private addresses should pass.
        assert_eq!(classify_forbidden_ip(ip("172.15.255.255")), None);
        assert_eq!(classify_forbidden_ip(ip("172.32.0.1")), None);
        assert_eq!(classify_forbidden_ip(ip("100.63.255.255")), None);
        assert_eq!(classify_forbidden_ip(ip("100.128.0.1")), None);
    }

    #[test]
    fn ipv6_and_embedded_ipv4_evasion_vectors_are_blocked() {
        let cases = [
            ("::", ForbiddenIpReason::Unspecified),
            ("::1", ForbiddenIpReason::Loopback),
            ("fe80::1", ForbiddenIpReason::LinkLocalOrMetadata),
            ("fc00::1", ForbiddenIpReason::PrivateNetwork),
            ("fd12:3456:789a::1", ForbiddenIpReason::PrivateNetwork),
            ("fd00:ec2::254", ForbiddenIpReason::LinkLocalOrMetadata),
            ("ff02::1", ForbiddenIpReason::Multicast),
            ("2001:db8::1", ForbiddenIpReason::ReservedOrDocumentation),
            ("2001::1", ForbiddenIpReason::ReservedOrDocumentation),
            ("100::1", ForbiddenIpReason::ReservedOrDocumentation),
            // IPv4-mapped IPv6 bypass attempts
            ("::ffff:127.0.0.1", ForbiddenIpReason::Loopback),
            ("::ffff:10.0.0.1", ForbiddenIpReason::PrivateNetwork),
            (
                "::ffff:169.254.169.254",
                ForbiddenIpReason::LinkLocalOrMetadata,
            ),
            // NAT64 well-known prefix wrapping private/metadata IPv4
            ("64:ff9b::127.0.0.1", ForbiddenIpReason::Loopback),
            (
                "64:ff9b::169.254.169.254",
                ForbiddenIpReason::LinkLocalOrMetadata,
            ),
            ("64:ff9b:1::1", ForbiddenIpReason::ReservedOrDocumentation),
            // 6to4 wrapping 127.0.0.1 (0x7f00:0001) and 169.254.169.254 (0xa9fe:a9fe)
            ("2002:7f00:0001::1", ForbiddenIpReason::Loopback),
            ("2002:a9fe:a9fe::1", ForbiddenIpReason::LinkLocalOrMetadata),
            // Deprecated IPv4-compatible IPv6
            ("::127.0.0.1", ForbiddenIpReason::Loopback),
        ];

        for (addr, expected) in cases {
            assert_eq!(
                classify_forbidden_ip(ip(addr)),
                Some(expected),
                "IPv6 address {addr}"
            );
        }

        // Canonicalization unwraps ::ffff:127.0.0.1 -> 127.0.0.1
        assert_eq!(
            canonicalize_ip(IpAddr::V6(Ipv6Addr::new(
                0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001
            ))),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert!(is_loopback_canonical(ip("::ffff:127.0.0.1")));
        assert!(is_cloud_metadata_ip(ip("::ffff:169.254.169.254")));
        assert!(is_cloud_metadata_ip(ip("fd00:ec2::254")));
    }
}

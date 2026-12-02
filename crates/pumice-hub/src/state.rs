//! Explicit state machines and domain enums for hosts, leases, and policies.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Explicit lifecycle state of a managed `pumiced` host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HostState {
    Enrolling,
    Ready,
    Draining,
    Offline,
    DrainingOffline,
}

impl HostState {
    /// Canonical database and JSON string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enrolling => "ENROLLING",
            Self::Ready => "READY",
            Self::Draining => "DRAINING",
            Self::Offline => "OFFLINE",
            Self::DrainingOffline => "DRAINING_OFFLINE",
        }
    }

    /// Parse a canonical state string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ENROLLING" => Some(Self::Enrolling),
            "READY" => Some(Self::Ready),
            "DRAINING" => Some(Self::Draining),
            "OFFLINE" => Some(Self::Offline),
            "DRAINING_OFFLINE" => Some(Self::DrainingOffline),
            _ => None,
        }
    }

    /// Return `true` if the host can accept new lease placements.
    #[must_use]
    pub const fn is_schedulable(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// Return `true` if `self -> next` is a legal state machine transition.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Enrolling,
                Self::Ready | Self::Draining | Self::Offline
            ) | (Self::Ready, Self::Draining | Self::Offline | Self::Ready)
                | (
                    Self::Draining,
                    Self::Ready | Self::DrainingOffline | Self::Draining
                )
                | (
                    Self::Offline,
                    Self::Ready | Self::DrainingOffline | Self::Offline
                )
                | (
                    Self::DrainingOffline,
                    Self::Draining | Self::Offline | Self::DrainingOffline
                )
        )
    }
}

impl fmt::Display for HostState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit lifecycle state of a scheduled compute lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LeaseState {
    Pending,
    Placed,
    Running,
    Completed,
    Failed,
    Expired,
}

impl LeaseState {
    /// Canonical database and JSON string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Placed => "PLACED",
            Self::Running => "RUNNING",
            Self::Completed => "COMPLETED",
            Self::Failed => "FAILED",
            Self::Expired => "EXPIRED",
        }
    }

    /// Parse a canonical lease state string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "PENDING" => Some(Self::Pending),
            "PLACED" => Some(Self::Placed),
            "RUNNING" => Some(Self::Running),
            "COMPLETED" => Some(Self::Completed),
            "FAILED" => Some(Self::Failed),
            "EXPIRED" => Some(Self::Expired),
            _ => None,
        }
    }

    /// Return `true` while the lease occupies host capacity or concurrency quota.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Placed | Self::Running)
    }

    /// Return `true` if the lease is in a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Expired)
    }

    /// Return `true` if `self -> next` is a legal state machine transition.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending, Self::Placed | Self::Failed | Self::Expired)
                | (Self::Placed, Self::Running | Self::Failed | Self::Expired)
                | (
                    Self::Running,
                    Self::Completed | Self::Failed | Self::Expired
                )
        )
    }
}

impl fmt::Display for LeaseState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Data-plane connectivity mode requested or granted for a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccessMode {
    Proxy,
    Direct,
    #[default]
    Hybrid,
}

impl AccessMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "PROXY",
            Self::Direct => "DIRECT",
            Self::Hybrid => "HYBRID",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "PROXY" => Some(Self::Proxy),
            "DIRECT" => Some(Self::Direct),
            "HYBRID" => Some(Self::Hybrid),
            _ => None,
        }
    }
}

/// Disk cache access mode permitted for a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CacheMode {
    #[default]
    Ro,
    Rw,
}

impl CacheMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "RO",
            Self::Rw => "RW",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "RO" => Some(Self::Ro),
            "RW" => Some(Self::Rw),
            _ => None,
        }
    }
}

/// Role assigned to a static hub API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApiRole {
    FleetAdmin,
    CiRunner,
    Developer,
}

impl ApiRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FleetAdmin => "FLEET_ADMIN",
            Self::CiRunner => "CI_RUNNER",
            Self::Developer => "DEVELOPER",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "FLEET_ADMIN" => Some(Self::FleetAdmin),
            "CI_RUNNER" => Some(Self::CiRunner),
            "DEVELOPER" => Some(Self::Developer),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_state_transitions_enforce_explicit_drain_preservation() {
        assert!(HostState::Enrolling.can_transition_to(HostState::Ready));
        assert!(HostState::Ready.can_transition_to(HostState::Draining));
        assert!(HostState::Draining.can_transition_to(HostState::DrainingOffline));
        assert!(HostState::DrainingOffline.can_transition_to(HostState::Draining));
        assert!(!HostState::DrainingOffline.can_transition_to(HostState::Ready));
        assert!(!HostState::Enrolling.can_transition_to(HostState::DrainingOffline));
        assert!(HostState::Ready.is_schedulable());
        assert!(!HostState::Draining.is_schedulable());
    }

    #[test]
    fn lease_state_transitions_enforce_terminal_absorption() {
        assert!(LeaseState::Pending.is_active());
        assert!(LeaseState::Placed.is_active());
        assert!(LeaseState::Running.is_active());
        assert!(!LeaseState::Completed.is_active());
        assert!(LeaseState::Expired.is_terminal());

        assert!(LeaseState::Pending.can_transition_to(LeaseState::Placed));
        assert!(LeaseState::Placed.can_transition_to(LeaseState::Running));
        assert!(LeaseState::Running.can_transition_to(LeaseState::Completed));
        assert!(!LeaseState::Pending.can_transition_to(LeaseState::Running));
        assert!(!LeaseState::Completed.can_transition_to(LeaseState::Expired));
        assert!(!LeaseState::Failed.can_transition_to(LeaseState::Running));
    }
}

//! Zero-trust host-side secret vault, opaque placeholder tokens, in-flight request injection,
//! and response scrubbing.
//!
//! Real credentials live strictly inside host memory wrapped in [`SecretValue`] (zeroized on drop
//! and redacted in `Debug`). Guests only ever receive opaque [`PlaceholderToken`] values via
//! [`SecretVault::guest_env`]. On outbound HTTP requests, the proxy substitutes placeholders
//! strictly when the normalized destination host matches that secret's allowlist, blocks
//! cross-host exfiltration attempts, and scrubs any echoed real secrets out of upstream responses
//! before bytes ever return to the guest.

mod inject;
mod scrub;
#[cfg(test)]
mod tests;
mod types;
mod vault;

pub use types::{
    GENERATED_PLACEHOLDER_PREFIX, InjectionReport, InjectionTargets, MIN_PLACEHOLDER_LEN,
    PlaceholderMismatchAction, PlaceholderToken, ScrubReport, SecretBinding, SecretValue,
};
pub use vault::{SecretVault, SecretVaultBuilder};

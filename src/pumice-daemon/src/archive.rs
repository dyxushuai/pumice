//! Hardened tar(.gz) validation, extraction, and guest path checks (Invariant I7).
//!
//! Canonical implementation lives in [`pumice_cas::safe_tar`].

pub use pumice_cas::safe_tar::{
    ArchiveStats, DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits, extract_tar_safe,
    validate_guest_path, validate_tar_bytes,
};

//! Hardened tar(.gz) validation, extraction, and guest path checks (Invariant I7).
//!
//! Canonical implementation lives in [`pumice_cas`].

pub use pumice_cas::{
    ArchiveStats, Compression, DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits,
    extract_tar_safe, validate_guest_path, validate_tar_bytes,
};

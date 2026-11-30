//! Error types for `pumice-disk`.

use std::io;
use std::path::PathBuf;

/// Convenience result alias for `pumice-disk` operations.
pub type Result<T> = std::result::Result<T, DiskError>;

/// Errors returned by `pumice-disk` operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiskError {
    /// A disk or snapshot identifier failed validation.
    #[error("invalid identifier: {0}")]
    InvalidName(String),

    /// A requested disk image size was zero or invalid.
    #[error("invalid disk size: {0}")]
    InvalidSize(String),

    /// A filesystem label or formatting option was invalid.
    #[error("invalid format option: {0}")]
    InvalidFormatOption(String),

    /// A path violated confinement or symlink-safety checks.
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),

    /// Target disk or snapshot already exists.
    #[error("image already exists: {}", .0.display())]
    AlreadyExists(PathBuf),

    /// Requested disk or snapshot does not exist.
    #[error("image not found: {}", .0.display())]
    NotFound(PathBuf),

    /// Disk operation would exceed configured logical or allocated quota.
    #[error(
        "disk quota exceeded: allocated={allocated_bytes} logical={logical_bytes} \
         quota={quota_bytes}"
    )]
    QuotaExceeded {
        allocated_bytes: u64,
        logical_bytes: u64,
        quota_bytes: u64,
    },

    /// Host formatting binary (such as `mkfs.ext4`) is missing or not executable.
    #[error("disk formatter unavailable: {0}")]
    FormatterUnavailable(String),

    /// Host formatting command exited unsuccessfully.
    #[error("disk formatting failed (exit={exit_code:?}): {stderr}")]
    FormatFailed {
        exit_code: Option<i32>,
        stderr: String,
    },

    /// Disk lock is currently held by another operation.
    #[error("disk is locked: {}", .0.display())]
    Locked(PathBuf),

    /// Underlying filesystem or OS error with context.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

impl DiskError {
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

//! Domain types for `pumice-disk`.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use crate::error::{DiskError, Result};

const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_EXT4_LABEL_LEN: usize = 16;

fn validate_identifier(raw: &str, kind: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > MAX_IDENTIFIER_LEN {
        return Err(DiskError::InvalidName(format!(
            "{kind} must be 1..={MAX_IDENTIFIER_LEN} bytes"
        )));
    }
    if raw == "." || raw == ".." || raw.starts_with('.') || raw.starts_with('-') {
        return Err(DiskError::InvalidName(format!(
            "{kind} {raw:?} has disallowed prefix or dot segment"
        )));
    }
    if raw.contains("..") {
        return Err(DiskError::InvalidName(format!(
            "{kind} {raw:?} must not contain '..'"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DiskError::InvalidName(format!(
            "{kind} {raw:?} contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validated workspace disk identifier (safe filename stem).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiskId(String);

impl DiskId {
    /// Construct a validated [`DiskId`].
    ///
    /// # Errors
    /// Returns [`DiskError::InvalidName`] if `raw` is empty, oversized, or contains unsafe
    /// path/flag characters.
    pub fn try_new(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        validate_identifier(&s, "disk id")?;
        Ok(Self(s))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DiskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for DiskId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for DiskId {
    type Err = DiskError;

    fn from_str(s: &str) -> Result<Self> {
        Self::try_new(s)
    }
}

impl TryFrom<&str> for DiskId {
    type Error = DiskError;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_new(value)
    }
}

impl TryFrom<String> for DiskId {
    type Error = DiskError;

    fn try_from(value: String) -> Result<Self> {
        Self::try_new(value)
    }
}

/// Validated snapshot identifier (safe filename stem).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId(String);

impl SnapshotId {
    /// Construct a validated [`SnapshotId`].
    ///
    /// # Errors
    /// Returns [`DiskError::InvalidName`] if `raw` is empty, oversized, or contains unsafe
    /// path/flag characters.
    pub fn try_new(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        validate_identifier(&s, "snapshot id")?;
        Ok(Self(s))
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SnapshotId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for SnapshotId {
    type Err = DiskError;

    fn from_str(s: &str) -> Result<Self> {
        Self::try_new(s)
    }
}

impl TryFrom<&str> for SnapshotId {
    type Error = DiskError;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_new(value)
    }
}

impl TryFrom<String> for SnapshotId {
    type Error = DiskError;

    fn try_from(value: String) -> Result<Self> {
        Self::try_new(value)
    }
}

/// Mechanism used to materialize a CoW clone or snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloneMethod {
    /// O(1) kernel reflink via `FICLONE` ioctl.
    Reflink,
    /// Sparse extent-preserving copy (`SEEK_DATA`/`SEEK_HOLE`) fallback.
    SparseCopy,
}

/// Overwrite policy when cloning into a destination path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OverwritePolicy {
    /// Fail with [`DiskError::AlreadyExists`] if the destination already exists.
    FailIfExists,
    /// Atomically replace an existing destination file on success.
    Replace,
}

/// Byte accounting for a raw disk or snapshot image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskUsage {
    /// Logical file size (`st_size`) in bytes.
    pub logical_bytes: u64,
    /// Physical allocated bytes on disk (`st_blocks * 512`).
    pub allocated_bytes: u64,
    /// Filesystem preferred I/O block size (`st_blksize`) in bytes.
    pub block_size: u64,
    /// Optional quota cap in bytes configured on the store.
    pub quota_bytes: Option<u64>,
}

impl DiskUsage {
    /// Returns `true` when physical allocation is strictly smaller than logical size.
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.allocated_bytes < self.logical_bytes
    }

    /// Returns `true` when `quota_bytes` is set and `allocated_bytes > quota_bytes`.
    #[must_use]
    pub const fn exceeds_quota(&self) -> bool {
        match self.quota_bytes {
            Some(limit) => self.allocated_bytes > limit,
            None => false,
        }
    }

    /// Remaining allocated bytes under `quota_bytes`, or `None` if no quota is set.
    #[must_use]
    pub const fn remaining_quota_bytes(&self) -> Option<u64> {
        match self.quota_bytes {
            Some(limit) => Some(limit.saturating_sub(self.allocated_bytes)),
            None => None,
        }
    }
}

/// Metadata returned when creating or inspecting a managed workspace disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    /// Disk identifier.
    pub id: DiskId,
    /// Host path to the raw image file.
    pub path: PathBuf,
    /// Logical and physical byte accounting.
    pub usage: DiskUsage,
}

/// Metadata returned from clone, snapshot, and rollback operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneReport {
    /// Source image path.
    pub src: PathBuf,
    /// Destination image path.
    pub dst: PathBuf,
    /// Whether `FICLONE` or sparse fallback was used.
    pub method: CloneMethod,
    /// Byte accounting of the resulting destination image.
    pub usage: DiskUsage,
}

/// Formatting options passed to [`crate::DiskFormatter`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskFormatOptions {
    /// Optional ext4 volume label (max 16 bytes, no NUL/`/`, no leading `-`).
    pub label: Option<String>,
    /// Optional ext4 block size in bytes (`1024`, `2048`, or `4096`).
    pub block_size: Option<u32>,
    /// Optional reserved blocks percentage (`0..=50`).
    pub reserved_blocks_pct: Option<u8>,
}

impl DiskFormatOptions {
    /// Validate formatting options prior to invoking `mkfs.ext4`.
    ///
    /// # Errors
    /// Returns [`DiskError::InvalidFormatOption`] if label, block size, or reserved percentage
    /// violates ext4 constraints.
    pub fn validate(&self) -> Result<()> {
        if let Some(label) = &self.label {
            if label.len() > MAX_EXT4_LABEL_LEN {
                return Err(DiskError::InvalidFormatOption(format!(
                    "ext4 label exceeds {MAX_EXT4_LABEL_LEN} bytes"
                )));
            }
            if label.contains('\0') || label.contains('/') || label.starts_with('-') {
                return Err(DiskError::InvalidFormatOption(format!(
                    "unsafe ext4 label {label:?}"
                )));
            }
        }
        if let Some(bs) = self.block_size
            && !matches!(bs, 1024 | 2048 | 4096)
        {
            return Err(DiskError::InvalidFormatOption(format!(
                "unsupported ext4 block size {bs} (expected 1024, 2048, or 4096)"
            )));
        }
        if let Some(pct) = self.reserved_blocks_pct
            && pct > 50
        {
            return Err(DiskError::InvalidFormatOption(format!(
                "reserved blocks percentage {pct} exceeds 50"
            )));
        }
        Ok(())
    }
}

/// Configuration for [`crate::DiskStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStoreConfig {
    /// Optional cap on total physical allocated bytes (`st_blocks * 512`) across the store.
    pub max_total_allocated_bytes: Option<u64>,
    /// Optional cap on logical size of any single disk image.
    pub max_disk_logical_bytes: Option<u64>,
}

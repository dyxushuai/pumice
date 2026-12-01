//! Disk formatting abstraction and `mkfs.ext4` host backend.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fmt, io};

use crate::error::{DiskError, Result};
use crate::types::DiskFormatOptions;

/// Abstraction over filesystem formatting of a pre-sized raw disk image.
pub trait DiskFormatter: fmt::Debug + Send + Sync {
    /// Format `image_path` as an ext4 filesystem using `opts`.
    ///
    /// # Errors
    /// Returns [`DiskError`] if options are invalid, the formatter binary is missing, or
    /// formatting fails.
    fn format_ext4(&self, image_path: &Path, opts: &DiskFormatOptions) -> Result<()>;
}

/// Host formatter backed by `mkfs.ext4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkfsExt4Formatter {
    mkfs_bin: PathBuf,
}

impl Default for MkfsExt4Formatter {
    fn default() -> Self {
        Self::new()
    }
}

impl MkfsExt4Formatter {
    /// Create a formatter invoking `mkfs.ext4` from `PATH`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            mkfs_bin: PathBuf::from("mkfs.ext4"),
        }
    }

    /// Create a formatter invoking a specific `mkfs.ext4` executable path.
    #[must_use]
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            mkfs_bin: path.into(),
        }
    }
}

impl DiskFormatter for MkfsExt4Formatter {
    fn format_ext4(&self, image_path: &Path, opts: &DiskFormatOptions) -> Result<()> {
        opts.validate()?;

        let mut cmd = Command::new(&self.mkfs_bin);
        cmd.arg("-F").arg("-q");
        if let Some(label) = &opts.label {
            cmd.arg("-L").arg(label);
        }
        if let Some(bs) = opts.block_size {
            cmd.arg("-b").arg(bs.to_string());
        }
        if let Some(pct) = opts.reserved_blocks_pct {
            cmd.arg("-m").arg(pct.to_string());
        }
        cmd.arg("--").arg(image_path);

        let output = match cmd.output() {
            Ok(out) => out,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(DiskError::FormatterUnavailable(format!(
                    "{} not found",
                    self.mkfs_bin.display()
                )));
            }
            Err(err) => {
                return Err(DiskError::io(
                    format!("spawning {}", self.mkfs_bin.display()),
                    err,
                ));
            }
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(DiskError::FormatFailed {
                exit_code: output.status.code(),
                stderr,
            });
        }

        Ok(())
    }
}

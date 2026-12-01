//! Advisory file locking (`flock`) for serializing disk image mutations.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::error::{DiskError, Result};
use crate::path_guard::resolve_single_child;

/// Exclusive advisory `flock` guard on a disk lock file.
#[derive(Debug)]
pub struct DiskLock {
    file: File,
    path: PathBuf,
}

impl DiskLock {
    /// Acquire a non-blocking exclusive advisory lock at `lock_dir/lock_file_name`.
    ///
    /// # Errors
    /// Returns [`DiskError::Locked`] if another holder already owns the lock, or
    /// [`DiskError::UnsafePath`] / [`DiskError::Io`] on path or OS errors.
    pub fn try_acquire(lock_dir: &Path, lock_file_name: &str) -> Result<Self> {
        Self::try_acquire_with_op(lock_dir, lock_file_name, libc::LOCK_EX | libc::LOCK_NB)
    }

    /// Acquire a non-blocking shared advisory lock at `lock_dir/lock_file_name`.
    ///
    /// # Errors
    /// Returns [`DiskError::Locked`] if an exclusive holder already owns the lock, or
    /// [`DiskError::UnsafePath`] / [`DiskError::Io`] on path or OS errors.
    pub fn try_acquire_shared(lock_dir: &Path, lock_file_name: &str) -> Result<Self> {
        Self::try_acquire_with_op(lock_dir, lock_file_name, libc::LOCK_SH | libc::LOCK_NB)
    }

    fn try_acquire_with_op(
        lock_dir: &Path,
        lock_file_name: &str,
        flock_op: libc::c_int,
    ) -> Result<Self> {
        let path = resolve_single_child(lock_dir, lock_file_name)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| DiskError::io(format!("opening lock file {}", path.display()), e))?;

        let meta = file
            .metadata()
            .map_err(|e| DiskError::io(format!("stat lock file {}", path.display()), e))?;
        if !meta.file_type().is_file() {
            return Err(DiskError::UnsafePath(format!(
                "lock path is not a regular file: {}",
                path.display()
            )));
        }

        // SAFETY: `file.as_raw_fd()` is an open file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), flock_op) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(DiskError::Locked(path));
            }
            return Err(DiskError::io(
                format!("acquiring flock on {}", path.display()),
                err,
            ));
        }

        Ok(Self { file, path })
    }

    /// Path to the lock file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DiskLock {
    fn drop(&mut self) {
        // SAFETY: `self.file.as_raw_fd()` remains valid until `self.file` drops after this block.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

//! Path confinement and symlink-safety guards for host disk storage.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use crate::error::{DiskError, Result};

/// Ensure `root` exists as a directory and return its canonicalized path.
///
/// Rejects roots that exist as symlinks or non-directories.
pub(crate) fn canonicalize_or_create_root(root: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DiskError::UnsafePath(format!(
                    "disk store root must not be a symlink: {}",
                    root.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(DiskError::UnsafePath(format!(
                    "disk store root is not a directory: {}",
                    root.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(root).map_err(|e| {
                DiskError::io(format!("creating disk store root {}", root.display()), e)
            })?;
        }
        Err(err) => {
            return Err(DiskError::io(
                format!("stat disk store root {}", root.display()),
                err,
            ));
        }
    }

    let canonical = fs::canonicalize(root)
        .map_err(|e| DiskError::io(format!("canonicalizing root {}", root.display()), e))?;
    Ok(canonical)
}

/// Ensure a direct child subdirectory `root/name` exists and is not a symlink.
pub(crate) fn ensure_subdir_nofollow(root: &Path, name: &str) -> Result<PathBuf> {
    let sub = resolve_single_child(root, name)?;
    match fs::symlink_metadata(&sub) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DiskError::UnsafePath(format!(
                    "managed directory must not be a symlink: {}",
                    sub.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(DiskError::UnsafePath(format!(
                    "managed path is not a directory: {}",
                    sub.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&sub)
                .map_err(|e| DiskError::io(format!("creating subdir {}", sub.display()), e))?;
        }
        Err(err) => {
            return Err(DiskError::io(format!("stat subdir {}", sub.display()), err));
        }
    }
    Ok(sub)
}

/// Validate that `child_name` is a single normal path component and stays strictly inside `parent`.
pub(crate) fn resolve_single_child(parent: &Path, child_name: &str) -> Result<PathBuf> {
    if child_name.is_empty() || child_name.contains('\0') {
        return Err(DiskError::UnsafePath(
            "child path segment must be non-empty without NUL".to_string(),
        ));
    }
    let mut comps = Path::new(child_name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(DiskError::UnsafePath(format!(
                "path segment {child_name:?} escapes parent directory"
            )));
        }
    }

    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| DiskError::io(format!("stat parent {}", parent.display()), e))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(DiskError::UnsafePath(format!(
            "parent directory is missing or symlink: {}",
            parent.display()
        )));
    }

    let joined = parent.join(child_name);
    if joined.parent() != Some(parent) {
        return Err(DiskError::UnsafePath(format!(
            "resolved path {} escaped parent {}",
            joined.display(),
            parent.display()
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(&joined)
        && meta.file_type().is_symlink()
    {
        return Err(DiskError::UnsafePath(format!(
            "target path must not be a symlink: {}",
            joined.display()
        )));
    }

    Ok(joined)
}

/// Open an existing regular file strictly without following symlinks.
pub(crate) fn open_regular_readonly_nofollow(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(DiskError::NotFound(path.to_path_buf()));
        }
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(DiskError::UnsafePath(format!(
                "refusing to follow symlink at {}",
                path.display()
            )));
        }
        Err(err) => {
            return Err(DiskError::io(format!("opening {}", path.display()), err));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| DiskError::io(format!("stat {}", path.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(DiskError::UnsafePath(format!(
            "path is not a regular file: {}",
            path.display()
        )));
    }
    Ok(file)
}

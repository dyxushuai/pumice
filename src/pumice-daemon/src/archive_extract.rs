//! On-disk hardened tar(.gz) extraction enforcing Invariant I7.
//!
//! Uses component-wise `symlink_metadata()` checks, `O_NOFOLLOW` file creation,
//! canonicalized parent directory verification, and multi-hop symlink target validation.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

use crate::archive::{ArchiveStats, ExtractLimits, sanitize_relative_path};

/// Safely extract a `.tar` or `.tar.gz` byte payload into `dest_root` enforcing Invariant I7.
pub fn extract_tar_safe(
    dest_root: &Path,
    data: &[u8],
    compressed: bool,
    limits: ExtractLimits,
) -> Result<ArchiveStats> {
    fs::create_dir_all(dest_root)
        .with_context(|| format!("failed to create destination dir {}", dest_root.display()))?;
    let canonical_root = fs::canonicalize(dest_root)
        .with_context(|| format!("failed to canonicalize {}", dest_root.display()))?;

    if compressed {
        let decoder = GzDecoder::new(data);
        extract_tar_reader(&canonical_root, decoder, limits)
    } else {
        extract_tar_reader(&canonical_root, data, limits)
    }
}

fn extract_tar_reader<R: Read>(
    canonical_root: &Path,
    reader: R,
    limits: ExtractLimits,
) -> Result<ArchiveStats> {
    let mut archive = Archive::new(reader);
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;

    for entry_res in archive
        .entries()
        .context("failed to read tar archive entries")?
    {
        let mut entry = entry_res.context("corrupted tar entry")?;
        let raw_path = entry
            .path()
            .context("invalid path in tar entry")?
            .into_owned();
        let entry_type = entry.header().entry_type();
        let rel_path = sanitize_relative_path(&raw_path)?;

        if rel_path.as_os_str().is_empty() {
            if entry_type == EntryType::Directory {
                continue;
            }
            bail!("unsafe tar entry rejected: empty relative path");
        }

        total_files = total_files.saturating_add(1);
        if total_files > u64::from(limits.max_files) {
            bail!("archive exceeds max_files limit ({})", limits.max_files);
        }

        ensure_no_symlink_components(canonical_root, &rel_path)?;

        match entry_type {
            EntryType::Directory => {
                let target = create_dir_chain_no_symlinks(canonical_root, &rel_path)?;
                if let Ok(mode) = entry.header().mode() {
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777));
                }
            }
            EntryType::Regular | EntryType::Continuous => {
                let parent_dir = match rel_path.parent() {
                    Some(rel_parent) if !rel_parent.as_os_str().is_empty() => {
                        create_dir_chain_no_symlinks(canonical_root, rel_parent)?
                    }
                    _ => canonical_root.to_path_buf(),
                };
                let leaf = rel_path
                    .file_name()
                    .context("tar regular file missing filename")?;
                let target = parent_dir.join(leaf);

                if let Ok(meta) = fs::symlink_metadata(&target)
                    && meta.file_type().is_symlink()
                {
                    bail!(
                        "unsafe tar entry rejected: refusing to overwrite symlink {}",
                        target.display()
                    );
                }

                let mut out = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&target)
                    .with_context(|| format!("failed to open output file {}", target.display()))?;

                let remaining = limits.max_bytes.saturating_sub(total_bytes);
                let written = copy_with_limit(&mut entry, &mut out, remaining)?;
                total_bytes = total_bytes.saturating_add(written);

                if let Ok(mode) = entry.header().mode() {
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777));
                }
            }
            EntryType::Symlink => {
                let link_target = entry
                    .link_name()
                    .context("failed reading tar symlink target")?
                    .context("tar symlink missing target")?
                    .into_owned();
                let parent_dir = match rel_path.parent() {
                    Some(rel_parent) if !rel_parent.as_os_str().is_empty() => {
                        create_dir_chain_no_symlinks(canonical_root, rel_parent)?
                    }
                    _ => canonical_root.to_path_buf(),
                };
                validate_symlink_target_on_disk(
                    canonical_root,
                    &parent_dir,
                    &rel_path,
                    &link_target,
                )?;
                let leaf = rel_path
                    .file_name()
                    .context("tar symlink missing filename")?;
                let target = parent_dir.join(leaf);
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "unsafe tar entry rejected: refusing to overwrite existing symlink {}",
                            target.display()
                        );
                    }
                    fs::remove_file(&target).with_context(|| {
                        format!("failed to replace existing file {}", target.display())
                    })?;
                }
                symlink(&link_target, &target).with_context(|| {
                    format!(
                        "failed to create symlink {} -> {}",
                        target.display(),
                        link_target.display()
                    )
                })?;
            }
            EntryType::Link => {
                bail!(
                    "unsafe tar entry rejected: hard links are not allowed ({})",
                    raw_path.display()
                );
            }
            other => {
                bail!(
                    "unsafe tar entry rejected: unsupported type {other:?} ({})",
                    raw_path.display()
                );
            }
        }
    }

    Ok(ArchiveStats {
        total_bytes,
        total_files,
    })
}

fn ensure_no_symlink_components(canonical_root: &Path, rel_path: &Path) -> Result<()> {
    let mut cur = canonical_root.to_path_buf();
    let mut components = rel_path.components().peekable();
    while let Some(comp) = components.next() {
        let Component::Normal(part) = comp else {
            bail!(
                "unsafe tar entry rejected: non-normal component in {}",
                rel_path.display()
            );
        };
        let is_leaf = components.peek().is_none();
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "unsafe tar entry rejected: {} traverses or overwrites symlink {}",
                        rel_path.display(),
                        cur.display()
                    );
                }
                if !is_leaf && !meta.is_dir() {
                    bail!(
                        "unsafe tar entry rejected: ancestor {} is not a directory",
                        cur.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to inspect extraction path {}", cur.display())
                });
            }
        }
    }
    Ok(())
}

fn create_dir_chain_no_symlinks(canonical_root: &Path, rel_dir: &Path) -> Result<PathBuf> {
    let mut cur = canonical_root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            bail!(
                "unsafe tar entry rejected: non-normal directory component in {}",
                rel_dir.display()
            );
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!(
                        "unsafe tar entry rejected: ancestor {} is a symlink",
                        cur.display()
                    );
                }
                if !meta.is_dir() {
                    bail!(
                        "unsafe tar entry rejected: ancestor {} is not a directory",
                        cur.display()
                    );
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("failed to create directory {}", cur.display()))?;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to inspect directory {}", cur.display()));
            }
        }
    }
    let resolved = fs::canonicalize(&cur)
        .with_context(|| format!("failed to canonicalize directory {}", cur.display()))?;
    if !resolved.starts_with(canonical_root) {
        bail!(
            "unsafe tar entry rejected: {} escapes destination root {}",
            cur.display(),
            canonical_root.display()
        );
    }
    Ok(resolved)
}

fn validate_symlink_target_on_disk(
    canonical_root: &Path,
    canonical_parent: &Path,
    link_path: &Path,
    link_target: &Path,
) -> Result<()> {
    if link_target.is_absolute() {
        bail!(
            "unsafe tar symlink rejected: absolute target {}",
            link_target.display()
        );
    }
    let mut normalized = canonical_parent.to_path_buf();
    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                normalized.push(p);
                if let Ok(meta) = fs::symlink_metadata(&normalized)
                    && meta.file_type().is_symlink()
                {
                    let resolved = fs::canonicalize(&normalized).with_context(|| {
                        format!(
                            "unsafe tar symlink rejected: {} traverses unresolvable symlink {}",
                            link_path.display(),
                            normalized.display()
                        )
                    })?;
                    if !resolved.starts_with(canonical_root) {
                        bail!(
                            "unsafe tar symlink rejected: {} -> {} escapes root",
                            link_path.display(),
                            link_target.display()
                        );
                    }
                    normalized = resolved;
                }
            }
            Component::ParentDir => {
                if !normalized.pop() || !normalized.starts_with(canonical_root) {
                    bail!(
                        "unsafe tar symlink rejected: {} -> {} escapes root",
                        link_path.display(),
                        link_target.display()
                    );
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "unsafe tar symlink rejected: absolute component in {}",
                    link_target.display()
                );
            }
        }
    }
    if !normalized.starts_with(canonical_root) {
        bail!(
            "unsafe tar symlink rejected: {} -> {} escapes root",
            link_path.display(),
            link_target.display()
        );
    }
    Ok(())
}

fn copy_with_limit<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    remaining: u64,
) -> Result<u64> {
    let mut buf = [0u8; 16 * 1024];
    let mut written: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .context("failed reading archive entry")?;
        if n == 0 {
            break;
        }
        let chunk_len = u64::try_from(n).unwrap_or(u64::MAX);
        written = written.saturating_add(chunk_len);
        if written > remaining {
            bail!("archive exceeds max_bytes limit");
        }
        writer
            .write_all(&buf[..n])
            .context("failed writing extracted file")?;
    }
    Ok(written)
}

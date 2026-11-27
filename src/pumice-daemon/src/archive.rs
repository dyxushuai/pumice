//! Hardened in-memory tar(.gz) validation and guest path checks enforcing Invariant I7.
//!
//! Protects the host from untrusted guest tar streams (path traversal, absolute paths,
//! symlink escape chains, dangling symlink overwrites, hardlinks, device/FIFO nodes,
//! and decompression/count bombs).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

pub use crate::archive_extract::extract_tar_safe;

/// Default maximum total decompressed bytes accepted from an untrusted sandbox (512 MiB).
pub const DEFAULT_MAX_COPY_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum entry count accepted from an untrusted sandbox.
pub const DEFAULT_MAX_COPY_FILES: u32 = 50_000;

/// Resource limits enforced on archives and files copied from a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_bytes: u64,
    pub max_files: u32,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_COPY_BYTES,
            max_files: DEFAULT_MAX_COPY_FILES,
        }
    }
}

impl ExtractLimits {
    /// Apply request-provided limits, substituting defaults when `0` is passed.
    #[must_use]
    pub fn from_request(max_bytes: u64, max_files: u32) -> Self {
        Self {
            max_bytes: if max_bytes == 0 {
                DEFAULT_MAX_COPY_BYTES
            } else {
                max_bytes
            },
            max_files: if max_files == 0 {
                DEFAULT_MAX_COPY_FILES
            } else {
                max_files
            },
        }
    }
}

/// Summary statistics returned after validating or extracting a tar archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveStats {
    pub total_bytes: u64,
    pub total_files: u64,
}

/// Validate a guest filesystem path supplied by a gRPC request.
pub fn validate_guest_path(guest_path: &str) -> Result<()> {
    if guest_path.is_empty() {
        bail!("guest_path must not be empty");
    }
    if guest_path.contains('\0') {
        bail!("guest_path must not contain NUL bytes");
    }
    if !guest_path.starts_with('/') {
        bail!("guest_path must be absolute: {guest_path}");
    }
    for comp in Path::new(guest_path).components() {
        if matches!(comp, Component::ParentDir) {
            bail!("guest_path must not contain '..': {guest_path}");
        }
    }
    Ok(())
}

/// Validate an untrusted tar (or `.tar.gz`) payload in memory without touching the filesystem.
///
/// Tracks every directory/file/symlink created by earlier entries in the stream so symlink-chain
/// attacks (such as `d -> .`, `d/pwn -> ../escaped.txt`, or `a/b/sub -> ../..` + `a/b/esc ->
/// sub/../escaped.txt`) are rejected before forwarding bytes to the client.
pub fn validate_tar_bytes(
    data: &[u8],
    compressed: bool,
    limits: ExtractLimits,
) -> Result<ArchiveStats> {
    if compressed {
        let decoder = GzDecoder::new(data);
        validate_tar_reader(decoder, limits)
    } else {
        validate_tar_reader(data, limits)
    }
}

fn validate_tar_reader<R: Read>(reader: R, limits: ExtractLimits) -> Result<ArchiveStats> {
    let mut archive = Archive::new(reader);
    let mut total_bytes: u64 = 0;
    let mut total_files: u64 = 0;
    let mut seen_symlinks: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut seen_non_dirs: BTreeSet<PathBuf> = BTreeSet::new();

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

        check_virtual_ancestors(&rel_path, &seen_symlinks, &seen_non_dirs)?;

        if seen_symlinks.contains_key(&rel_path) {
            bail!(
                "unsafe tar entry rejected: refuses to overwrite symlink {}",
                rel_path.display()
            );
        }

        match entry_type {
            EntryType::Directory => {}
            EntryType::Regular | EntryType::Continuous => {
                let remaining = limits.max_bytes.saturating_sub(total_bytes);
                let actual = count_reader_with_limit(&mut entry, remaining)?;
                total_bytes = total_bytes.saturating_add(actual);
                seen_non_dirs.insert(rel_path);
            }
            EntryType::Symlink => {
                let link_target = entry
                    .link_name()
                    .context("failed reading tar symlink target")?
                    .context("tar symlink missing target")?
                    .into_owned();
                validate_virtual_symlink(&rel_path, &link_target, &seen_symlinks)?;
                seen_symlinks.insert(rel_path.clone(), link_target);
                seen_non_dirs.insert(rel_path);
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

pub(crate) fn sanitize_relative_path(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir => {
                bail!(
                    "unsafe tar entry rejected: path traversal component in {}",
                    path.display()
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "unsafe tar entry rejected: absolute path in {}",
                    path.display()
                );
            }
        }
    }
    Ok(clean)
}

fn check_virtual_ancestors(
    rel_path: &Path,
    seen_symlinks: &BTreeMap<PathBuf, PathBuf>,
    seen_non_dirs: &BTreeSet<PathBuf>,
) -> Result<()> {
    let mut cur = PathBuf::new();
    let mut comps = rel_path.components().peekable();
    while let Some(comp) = comps.next() {
        let Component::Normal(part) = comp else {
            bail!(
                "unsafe tar entry rejected: non-normal component in {}",
                rel_path.display()
            );
        };
        cur.push(part);
        let is_leaf = comps.peek().is_none();
        if !is_leaf {
            if seen_symlinks.contains_key(&cur) {
                bail!(
                    "unsafe tar entry rejected: {} traverses symlink {}",
                    rel_path.display(),
                    cur.display()
                );
            }
            if seen_non_dirs.contains(&cur) {
                bail!(
                    "unsafe tar entry rejected: ancestor {} is not a directory",
                    cur.display()
                );
            }
        }
    }
    Ok(())
}

fn validate_virtual_symlink(
    link_path: &Path,
    link_target: &Path,
    seen_symlinks: &BTreeMap<PathBuf, PathBuf>,
) -> Result<()> {
    if link_target.is_absolute() {
        bail!(
            "unsafe tar symlink rejected: absolute target {}",
            link_target.display()
        );
    }

    let parent = link_path.parent().unwrap_or_else(|| Path::new(""));
    let mut stack: Vec<std::ffi::OsString> = parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            _ => None,
        })
        .collect();

    resolve_virtual_components(&mut stack, link_path, link_target, seen_symlinks, 0)
}

fn resolve_virtual_components(
    stack: &mut Vec<std::ffi::OsString>,
    link_path: &Path,
    target: &Path,
    seen_symlinks: &BTreeMap<PathBuf, PathBuf>,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        bail!(
            "unsafe tar symlink rejected: symlink loop resolving {}",
            link_path.display()
        );
    }
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                stack.push(p.to_os_string());
                let cur: PathBuf = stack.iter().collect();
                if let Some(next_target) = seen_symlinks.get(&cur) {
                    stack.pop();
                    resolve_virtual_components(
                        stack,
                        link_path,
                        next_target,
                        seen_symlinks,
                        depth + 1,
                    )?;
                }
            }
            Component::ParentDir => {
                if stack.pop().is_none() {
                    bail!(
                        "unsafe tar symlink rejected: {} -> {} escapes root",
                        link_path.display(),
                        target.display()
                    );
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "unsafe tar symlink rejected: absolute target {}",
                    target.display()
                );
            }
        }
    }
    Ok(())
}

fn count_reader_with_limit<R: Read>(reader: &mut R, remaining: u64) -> Result<u64> {
    let mut buf = [0u8; 16 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .context("failed reading archive entry")?;
        if n == 0 {
            break;
        }
        let chunk_len = u64::try_from(n).unwrap_or(u64::MAX);
        total = total.saturating_add(chunk_len);
        if total > remaining {
            bail!("archive exceeds max_bytes limit");
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use tar::{Builder, Header};

    fn make_raw_tar_with_path(
        raw_name: &[u8],
        entry_type: EntryType,
        link: Option<&str>,
    ) -> Vec<u8> {
        let mut hdr = Header::new_gnu();
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_entry_type(entry_type);
        let bytes = hdr.as_mut_bytes();
        bytes[..raw_name.len()].copy_from_slice(raw_name);
        if let Some(target) = link {
            let tb = target.as_bytes();
            bytes[157..157 + tb.len()].copy_from_slice(tb);
        }
        hdr.set_cksum();

        let mut out = Vec::new();
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    #[test]
    fn rejects_path_traversal_and_absolute_paths() {
        let trav = make_raw_tar_with_path(b"../escape.txt", EntryType::Regular, None);
        let err = validate_tar_bytes(&trav, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("path traversal"), "err={err}");

        let abs = make_raw_tar_with_path(b"/etc/passwd", EntryType::Regular, None);
        let err = validate_tar_bytes(&abs, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("absolute path"), "err={err}");
    }

    #[test]
    fn rejects_symlink_chain_tar_slip_in_memory_and_on_disk() {
        let mut builder = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        builder.append_link(&mut h1, "d", ".").unwrap();

        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut h2, "d/pwn", "../escaped.txt")
            .unwrap();

        let mut h3 = Header::new_gnu();
        h3.set_size(6);
        h3.set_mode(0o644);
        h3.set_entry_type(EntryType::Regular);
        builder.append_data(&mut h3, "pwn", &b"pwned!"[..]).unwrap();

        let raw_tar = builder.into_inner().unwrap();

        let mem_err = validate_tar_bytes(&raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(mem_err.to_string().contains("symlink"), "err={mem_err}");

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        let disk_err =
            extract_tar_safe(&dest, &raw_tar, false, ExtractLimits::default()).unwrap_err();
        assert!(disk_err.to_string().contains("symlink"), "err={disk_err}");
        assert!(!outer.path().join("escaped.txt").exists());
    }

    #[test]
    fn rejects_multi_hop_symlink_escape() {
        let mut builder = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        builder.append_link(&mut h1, "a/b/sub", "../..").unwrap();

        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut h2, "a/b/esc", "sub/../escaped.txt")
            .unwrap();

        let raw = builder.into_inner().unwrap();
        let mem_err = validate_tar_bytes(&raw, false, ExtractLimits::default()).unwrap_err();
        assert!(
            mem_err.to_string().contains("escapes root"),
            "err={mem_err}"
        );

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        let disk_err = extract_tar_safe(&dest, &raw, false, ExtractLimits::default()).unwrap_err();
        assert!(
            disk_err.to_string().contains("escapes root"),
            "err={disk_err}"
        );
    }

    #[test]
    fn rejects_dangling_symlink_overwrite_hardlinks_devices_and_limits() {
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        symlink("../escaped.txt", dest.join("pwn")).unwrap();

        let mut b = Builder::new(Vec::new());
        let mut h = Header::new_gnu();
        h.set_size(4);
        h.set_mode(0o644);
        h.set_entry_type(EntryType::Regular);
        b.append_data(&mut h, "pwn", &b"boom"[..]).unwrap();
        let raw = b.into_inner().unwrap();
        let err = extract_tar_safe(&dest, &raw, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "err={err}");
        assert!(!outer.path().join("escaped.txt").exists());

        let hard = make_raw_tar_with_path(b"link", EntryType::Link, Some("target"));
        let err = validate_tar_bytes(&hard, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("hard links"), "err={err}");

        let fifo = make_raw_tar_with_path(b"pipe", EntryType::Fifo, None);
        let err = validate_tar_bytes(&fifo, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("unsupported type"), "err={err}");

        let cdev = make_raw_tar_with_path(b"null", EntryType::Char, None);
        let err = validate_tar_bytes(&cdev, false, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("unsupported type"), "err={err}");

        let mut b2 = Builder::new(Vec::new());
        for i in 0..3 {
            let mut hdr = Header::new_gnu();
            hdr.set_size(10);
            hdr.set_mode(0o644);
            hdr.set_entry_type(EntryType::Regular);
            b2.append_data(&mut hdr, format!("f{i}.txt"), &[b'x'; 10][..])
                .unwrap();
        }
        let raw2 = b2.into_inner().unwrap();
        let count_err = validate_tar_bytes(
            &raw2,
            false,
            ExtractLimits {
                max_bytes: 1024,
                max_files: 2,
            },
        )
        .unwrap_err();
        assert!(
            count_err.to_string().contains("max_files"),
            "err={count_err}"
        );

        let size_err = validate_tar_bytes(
            &raw2,
            false,
            ExtractLimits {
                max_bytes: 20,
                max_files: 10,
            },
        )
        .unwrap_err();
        assert!(size_err.to_string().contains("max_bytes"), "err={size_err}");
    }
}

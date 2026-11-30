//! Hardened host filesystem operations enforcing `O_NOFOLLOW` and canonical root confinement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{CasError, Result};
use crate::object::FlatEntry;
use crate::path_guard::{reject_special_file_type, validate_rel_path_policy};
use crate::types::{CasLimits, Digest, EntryMode, GitDirPolicy, RelPath};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Whether [`ensure_no_symlink_components`] rejects a symlink at the leaf component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafSymlinkCheck {
    Reject,
    Allow,
}

/// Counters collected while safely walking a host directory.
#[derive(Debug, Default)]
pub(crate) struct WalkCounters {
    pub(crate) seen_entries: u64,
    pub(crate) files: u64,
    pub(crate) dirs: u64,
    pub(crate) symlinks: u64,
    pub(crate) total_bytes: u64,
}

/// Canonicalize an existing root directory and verify it is a directory.
pub(crate) fn canonicalize_root(root: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(root)
        .map_err(|e| CasError::io(format!("canonicalize root {}", root.display()), e))?;
    let meta = fs::symlink_metadata(&canonical)
        .map_err(|e| CasError::io(format!("stat root {}", canonical.display()), e))?;
    if !meta.is_dir() {
        return Err(CasError::InvalidPath(format!(
            "workspace root is not a directory: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Ensure no ancestor component of `rel` under `canonical_root` is a symlink or non-directory.
pub(crate) fn ensure_no_symlink_components(
    canonical_root: &Path,
    rel: &RelPath,
    leaf_check: LeafSymlinkCheck,
) -> Result<()> {
    let mut cur = canonical_root.to_path_buf();
    let mut segments = rel.segments().peekable();
    while let Some(seg) = segments.next() {
        let is_leaf = segments.peek().is_none();
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !is_leaf || leaf_check == LeafSymlinkCheck::Reject {
                        return Err(CasError::UnsafePath(format!(
                            "{rel} traverses or overwrites symlink {}",
                            cur.display()
                        )));
                    }
                } else if !is_leaf && !meta.is_dir() {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor {} of {rel} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(CasError::io(format!("inspect path {}", cur.display()), err));
            }
        }
    }
    Ok(())
}

/// Create a chain of subdirectories under `canonical_root`, rejecting any symlink or non-directory.
pub(crate) fn create_dir_chain_no_symlinks(
    canonical_root: &Path,
    rel_dir: &RelPath,
) -> Result<PathBuf> {
    let mut cur = canonical_root.to_path_buf();
    for seg in rel_dir.segments() {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor directory {} is a symlink",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor {} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| CasError::io(format!("create directory {}", cur.display()), e))?;
            }
            Err(err) => {
                return Err(CasError::io(
                    format!("inspect directory {}", cur.display()),
                    err,
                ));
            }
        }
    }

    let resolved = fs::canonicalize(&cur)
        .map_err(|e| CasError::io(format!("canonicalize directory {}", cur.display()), e))?;
    if !resolved.starts_with(canonical_root) {
        return Err(CasError::UnsafePath(format!(
            "directory {} escapes root {}",
            cur.display(),
            canonical_root.display()
        )));
    }
    Ok(resolved)
}

/// Open an existing regular file under `canonical_root` for reading with `O_NOFOLLOW`.
pub(crate) fn open_file_nofollow_read(canonical_root: &Path, rel: &RelPath) -> Result<File> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Reject)?;
    let full = canonical_root.join(rel.to_path_buf());
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&full)
        .map_err(|e| CasError::io(format!("open file with O_NOFOLLOW {}", full.display()), e))?;
    let meta = file
        .metadata()
        .map_err(|e| CasError::io(format!("fstat {}", full.display()), e))?;
    reject_special_file_type(&full, meta.file_type())?;
    if !meta.is_file() {
        return Err(CasError::UnsafePath(format!(
            "expected regular file at {}",
            full.display()
        )));
    }
    Ok(file)
}

/// Atomically write a regular file under `canonical_root` using `O_NOFOLLOW` temp file + rename.
pub(crate) fn write_file_atomic_nofollow(
    canonical_root: &Path,
    rel: &RelPath,
    content: &[u8],
    mode: EntryMode,
) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Reject)?;
    let parent_dir = match rel.parent() {
        Some(parent) => create_dir_chain_no_symlinks(canonical_root, &parent)?,
        None => canonical_root.to_path_buf(),
    };
    let target = parent_dir.join(rel.file_name());

    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite symlink {}",
                target.display()
            )));
        }
        if meta.is_dir() {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite directory with file at {}",
                target.display()
            )));
        }
    }

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!(".pumice-cas-tmp-{}-{seq}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| CasError::io(format!("create temp file {}", tmp_path.display()), e))?;
        out.write_all(content)
            .map_err(|e| CasError::io(format!("write temp file {}", tmp_path.display()), e))?;
        out.set_permissions(fs::Permissions::from_mode(mode.bits()))
            .map_err(|e| CasError::io(format!("chmod temp file {}", tmp_path.display()), e))?;
        drop(out);

        fs::rename(&tmp_path, &target).map_err(|e| {
            CasError::io(
                format!(
                    "atomic rename {} -> {}",
                    tmp_path.display(),
                    target.display()
                ),
                e,
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Safely create a symlink under `canonical_root` after on-disk confinement validation.
pub(crate) fn create_symlink_nofollow(
    canonical_root: &Path,
    rel: &RelPath,
    target: &str,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    // Reject any symlink in ancestor components; handle leaf symlink explicitly below.
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let parent_dir = match rel.parent() {
        Some(parent) => create_dir_chain_no_symlinks(canonical_root, &parent)?,
        None => canonical_root.to_path_buf(),
    };
    validate_symlink_target_on_disk(
        canonical_root,
        &parent_dir,
        rel,
        target,
        max_depth,
        git_policy,
    )?;

    let dest = parent_dir.join(rel.file_name());
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() {
            let existing = fs::read_link(&dest)
                .map_err(|e| CasError::io(format!("read_link {}", dest.display()), e))?;
            if existing == Path::new(target) {
                return Ok(());
            }
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite existing symlink {}",
                dest.display()
            )));
        }
        if meta.is_dir() {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite directory with symlink {}",
                dest.display()
            )));
        }
        fs::remove_file(&dest).map_err(|e| {
            CasError::io(format!("remove file before symlink {}", dest.display()), e)
        })?;
    }

    symlink(target, &dest)
        .map_err(|e| CasError::io(format!("create symlink {} -> {target}", dest.display()), e))
}

/// Validate a symlink target against the on-disk directory hierarchy under `canonical_root`.
///
/// Uses iterative `read_link` component resolution instead of `fs::canonicalize` so valid chained
/// or dangling relative symlinks staying within `canonical_root` are accepted regardless of
/// materialization order, while escapes, cycles, and `.git` traversals are rejected.
pub(crate) fn validate_symlink_target_on_disk(
    canonical_root: &Path,
    canonical_parent: &Path,
    rel_link: &RelPath,
    target: &str,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    if target.is_empty() || target.contains('\0') {
        return Err(CasError::UnsafePath(format!(
            "invalid symlink target for {rel_link}"
        )));
    }
    let link_target = Path::new(target);
    if link_target.is_absolute() {
        return Err(CasError::UnsafePath(format!(
            "absolute symlink target rejected: {rel_link} -> {target}"
        )));
    }

    let mut normalized = canonical_parent.to_path_buf();
    let mut hops = 0usize;
    resolve_on_disk_components(
        canonical_root,
        &mut normalized,
        rel_link,
        link_target,
        &mut hops,
        max_depth,
        git_policy,
    )?;

    if !normalized.starts_with(canonical_root) {
        return Err(CasError::UnsafePath(format!(
            "symlink {rel_link} -> {target} escapes root"
        )));
    }
    if git_policy == GitDirPolicy::Protect
        && let Ok(rel_resolved) = normalized.strip_prefix(canonical_root)
        && rel_resolved.components().any(|c| {
            matches!(c, Component::Normal(s) if s.to_str().is_some_and(|v| v.eq_ignore_ascii_case(".git")))
        })
    {
        return Err(CasError::ProtectedPath(format!(
            "symlink {rel_link} -> {target} resolves into protected .git path"
        )));
    }

    Ok(())
}

fn resolve_on_disk_components(
    canonical_root: &Path,
    normalized: &mut PathBuf,
    rel_link: &RelPath,
    target: &Path,
    hops: &mut usize,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                if git_policy == GitDirPolicy::Protect
                    && p.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                {
                    return Err(CasError::ProtectedPath(format!(
                        "symlink {rel_link} -> {} references protected .git component",
                        target.display()
                    )));
                }
                normalized.push(p);
                if let Ok(meta) = fs::symlink_metadata(&*normalized)
                    && meta.file_type().is_symlink()
                {
                    *hops += 1;
                    if *hops > max_depth {
                        return Err(CasError::UnsafePath(format!(
                            "symlink depth exceeded on disk for {rel_link}"
                        )));
                    }
                    let next_target = fs::read_link(&*normalized).map_err(|e| {
                        CasError::io(format!("read_link {}", normalized.display()), e)
                    })?;
                    if next_target.is_absolute() {
                        return Err(CasError::UnsafePath(format!(
                            "symlink {rel_link} traverses absolute symlink {}",
                            normalized.display()
                        )));
                    }
                    normalized.pop();
                    resolve_on_disk_components(
                        canonical_root,
                        normalized,
                        rel_link,
                        &next_target,
                        hops,
                        max_depth,
                        git_policy,
                    )?;
                }
            }
            Component::ParentDir => {
                if *normalized == canonical_root
                    || !normalized.pop()
                    || !normalized.starts_with(canonical_root)
                {
                    return Err(CasError::UnsafePath(format!(
                        "symlink {rel_link} -> {} escapes root",
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CasError::UnsafePath(format!(
                    "absolute symlink component rejected: {rel_link} -> {}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

/// Safely set permission bits on an existing non-symlink directory under `canonical_root`.
pub(crate) fn set_dir_mode_nofollow(
    canonical_root: &Path,
    rel: &RelPath,
    mode: EntryMode,
) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Reject)?;
    let full = canonical_root.join(rel.to_path_buf());
    let meta = fs::symlink_metadata(&full)
        .map_err(|e| CasError::io(format!("stat dir {}", full.display()), e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CasError::UnsafePath(format!(
            "refusing to chmod non-directory {}",
            full.display()
        )));
    }
    fs::set_permissions(&full, fs::Permissions::from_mode(mode.bits()))
        .map_err(|e| CasError::io(format!("chmod dir {}", full.display()), e))
}

/// If an existing non-symlink directory at `rel` lacks owner `rwx` (`0o700`), temporarily add
/// `0o700` and return its original masked [`EntryMode`] so the caller can restore it afterward.
pub(crate) fn ensure_dir_owner_writable(
    canonical_root: &Path,
    rel: &RelPath,
) -> Result<Option<EntryMode>> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let full = canonical_root.join(rel.to_path_buf());
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CasError::io(format!("stat dir {}", full.display()), e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(None);
    }
    let orig = EntryMode::from_raw(meta.permissions().mode());
    if (orig.bits() & 0o700) == 0o700 {
        return Ok(None);
    }
    let writable = EntryMode::from_raw(orig.bits() | 0o700);
    fs::set_permissions(&full, fs::Permissions::from_mode(writable.bits()))
        .map_err(|e| CasError::io(format!("temporarily chmod dir {}", full.display()), e))?;
    Ok(Some(orig))
}

/// Remove a file, symlink, or empty directory under `canonical_root` without following symlinks.
pub(crate) fn remove_path_nofollow(canonical_root: &Path, rel: &RelPath) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let full = canonical_root.join(rel.to_path_buf());
    match fs::symlink_metadata(&full) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                match fs::remove_dir(&full) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
                    Err(err) => Err(CasError::io(
                        format!("remove directory {}", full.display()),
                        err,
                    )),
                }
            } else {
                fs::remove_file(&full)
                    .map_err(|e| CasError::io(format!("remove file {}", full.display()), e))
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CasError::io(
            format!("inspect path for removal {}", full.display()),
            err,
        )),
    }
}

/// Recursively remove a directory tree under `canonical_root` without following any symlinks.
pub(crate) fn remove_dir_tree_nofollow(canonical_root: &Path, rel: &RelPath) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let full = canonical_root.join(rel.to_path_buf());
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CasError::io(format!("stat {}", full.display()), e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return fs::remove_file(&full)
            .map_err(|e| CasError::io(format!("remove {}", full.display()), e));
    }

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o700) != 0o700 {
        fs::set_permissions(&full, fs::Permissions::from_mode(mode | 0o700))
            .map_err(|e| CasError::io(format!("chmod dir for removal {}", full.display()), e))?;
    }

    let entries =
        fs::read_dir(&full).map_err(|e| CasError::io(format!("read_dir {}", full.display()), e))?;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|e| CasError::io(format!("read_dir entry {}", full.display()), e))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(CasError::InvalidPath(format!(
                "non-UTF-8 entry in {}",
                full.display()
            )));
        };
        let child_rel = rel.join_segment(name_str)?;
        remove_dir_tree_nofollow(canonical_root, &child_rel)?;
    }

    fs::remove_dir(&full).map_err(|e| CasError::io(format!("remove_dir {}", full.display()), e))
}

/// Read up to `limit` bytes from `reader`, failing with [`CasError::LimitExceeded`] if exceeded.
pub(crate) fn read_bytes_with_limit<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| CasError::io("read bounded stream", e))?;
        if n == 0 {
            break;
        }
        let chunk = u64::try_from(n).unwrap_or(u64::MAX);
        total = total.saturating_add(chunk);
        if total > limit {
            return Err(CasError::LimitExceeded(format!(
                "stream exceeded byte limit ({limit})"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Canonical hardened host directory walker shared by CAS snapshotting and drift scanning.
///
/// Uses `symlink_metadata`, rejects special devices/FIFOs/sockets, opens regular files with
/// `O_NOFOLLOW`, enforces `limits` and `git_policy`, and delegates file-byte handling to
/// `on_file` (either persisting blobs or computing read-only digests).
pub(crate) fn walk_host_dir_safe<F>(
    canonical_root: &Path,
    limits: &CasLimits,
    git_policy: GitDirPolicy,
    ignore_names: &BTreeSet<String>,
    on_file: &mut F,
) -> Result<(BTreeMap<RelPath, FlatEntry>, WalkCounters)>
where
    F: FnMut(&[u8]) -> Result<Digest>,
{
    let mut entries = BTreeMap::new();
    let mut counters = WalkCounters::default();
    walk_rec(
        canonical_root,
        None,
        limits,
        git_policy,
        ignore_names,
        &mut entries,
        &mut counters,
        on_file,
    )?;
    Ok((entries, counters))
}

#[allow(clippy::too_many_arguments)]
fn walk_rec<F>(
    canonical_root: &Path,
    rel_dir: Option<&RelPath>,
    limits: &CasLimits,
    git_policy: GitDirPolicy,
    ignore_names: &BTreeSet<String>,
    entries: &mut BTreeMap<RelPath, FlatEntry>,
    counters: &mut WalkCounters,
    on_file: &mut F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<Digest>,
{
    let cur_dir = match rel_dir {
        Some(rel) => canonical_root.join(rel.to_path_buf()),
        None => canonical_root.to_path_buf(),
    };

    let mut dir_entries: Vec<fs::DirEntry> = fs::read_dir(&cur_dir)
        .map_err(|e| CasError::io(format!("read_dir {}", cur_dir.display()), e))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| CasError::io(format!("read_dir entry {}", cur_dir.display()), e))?;
    dir_entries.sort_by_key(fs::DirEntry::file_name);

    for entry in dir_entries {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            return Err(CasError::InvalidPath(format!(
                "non-UTF-8 filename in {}",
                cur_dir.display()
            )));
        };
        if ignore_names.contains(name) {
            continue;
        }

        let child_rel = match rel_dir {
            Some(parent) => parent.join_segment(name)?,
            None => RelPath::parse(name)?,
        };
        validate_rel_path_policy(&child_rel, limits, git_policy)?;

        counters.seen_entries = counters.seen_entries.saturating_add(1);
        if counters.seen_entries > u64::from(limits.max_files) {
            return Err(CasError::LimitExceeded(format!(
                "directory walk exceeded max_files ({})",
                limits.max_files
            )));
        }

        let child_path = cur_dir.join(name);
        let meta = fs::symlink_metadata(&child_path)
            .map_err(|e| CasError::io(format!("lstat {}", child_path.display()), e))?;
        let ft = meta.file_type();
        reject_special_file_type(&child_path, ft)?;

        if ft.is_symlink() {
            let raw_target = fs::read_link(&child_path)
                .map_err(|e| CasError::io(format!("read_link {}", child_path.display()), e))?;
            let target = raw_target
                .to_str()
                .ok_or_else(|| {
                    CasError::UnsafePath(format!("non-UTF-8 symlink target at {child_rel}"))
                })?
                .to_owned();
            entries.insert(child_rel, FlatEntry::Symlink { target });
            counters.symlinks = counters.symlinks.saturating_add(1);
        } else if ft.is_dir() {
            let mode = EntryMode::from_raw(meta.permissions().mode());
            entries.insert(child_rel.clone(), FlatEntry::Dir { mode });
            counters.dirs = counters.dirs.saturating_add(1);
            walk_rec(
                canonical_root,
                Some(&child_rel),
                limits,
                git_policy,
                ignore_names,
                entries,
                counters,
                on_file,
            )?;
        } else if ft.is_file() {
            let mut file = open_file_nofollow_read(canonical_root, &child_rel)?;
            let remaining = limits.max_bytes.saturating_sub(counters.total_bytes);
            let limit = remaining.min(limits.max_file_bytes);
            let bytes = read_bytes_with_limit(&mut file, limit)?;
            let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            counters.total_bytes = counters.total_bytes.saturating_add(size);

            let digest = on_file(&bytes)?;
            let mode = EntryMode::from_raw(meta.permissions().mode());
            entries.insert(child_rel, FlatEntry::File { digest, size, mode });
            counters.files = counters.files.saturating_add(1);
        }
    }
    Ok(())
}

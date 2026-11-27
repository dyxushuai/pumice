//! Invariant I7 virtual tree, symlink-graph, and policy validation.
//!
//! Tracks virtual symlink maps to detect multi-hop symlink escapes and cycles before any tree
//! is committed or materialized, and enforces `.git` protection and path-depth limits.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};

use crate::error::{CasError, Result};
use crate::object::FlatEntry;
use crate::types::{CasLimits, GitDirPolicy, RelPath};

/// Validate a workspace-relative path against depth and `.git` policies.
pub(crate) fn validate_rel_path_policy(
    path: &RelPath,
    limits: &CasLimits,
    git_policy: GitDirPolicy,
) -> Result<()> {
    if path.depth() > limits.max_path_depth {
        return Err(CasError::LimitExceeded(format!(
            "path depth {} exceeds max_path_depth ({}): {path}",
            path.depth(),
            limits.max_path_depth
        )));
    }
    if git_policy == GitDirPolicy::Protect && path.has_git_dir_component() {
        return Err(CasError::ProtectedPath(path.as_str().to_owned()));
    }
    Ok(())
}

/// Validate a Unix [`fs::FileType`] and reject special device/IPC nodes.
pub(crate) fn reject_special_file_type(path: &Path, file_type: fs::FileType) -> Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let kind = if file_type.is_fifo() {
        Some("fifo")
    } else if file_type.is_socket() {
        Some("socket")
    } else if file_type.is_char_device() {
        Some("char_device")
    } else if file_type.is_block_device() {
        Some("block_device")
    } else if !file_type.is_file() && !file_type.is_dir() && !file_type.is_symlink() {
        Some("unknown")
    } else {
        None
    };

    if let Some(kind) = kind {
        return Err(CasError::UnsupportedEntryType {
            path: path.display().to_string(),
            kind: kind.to_owned(),
        });
    }
    Ok(())
}

/// In-memory virtual filesystem validator for streaming tar ingestion.
#[derive(Debug, Default)]
pub(crate) struct VirtualTreeValidator {
    seen_symlinks: BTreeMap<RelPath, String>,
    seen_non_dirs: BTreeSet<RelPath>,
}

impl VirtualTreeValidator {
    /// Create an empty virtual validator.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Reject entries whose ancestors are symlinks or regular files, or that overwrite a symlink.
    pub(crate) fn check_entry_placement(&self, rel: &RelPath) -> Result<()> {
        let mut ancestor = String::new();
        let mut segments = rel.segments().peekable();
        while let Some(seg) = segments.next() {
            if !ancestor.is_empty() {
                ancestor.push('/');
            }
            ancestor.push_str(seg);
            let is_leaf = segments.peek().is_none();
            if !is_leaf {
                let anc_path = RelPath::parse(&ancestor)?;
                if self.seen_symlinks.contains_key(&anc_path) {
                    return Err(CasError::UnsafePath(format!(
                        "{rel} traverses symlink ancestor {anc_path}"
                    )));
                }
                if self.seen_non_dirs.contains(&anc_path) {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor {anc_path} of {rel} is not a directory"
                    )));
                }
            }
        }

        if self.seen_symlinks.contains_key(rel) {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite existing symlink {rel}"
            )));
        }
        Ok(())
    }

    /// Record a regular file entry.
    pub(crate) fn record_file(&mut self, rel: RelPath) {
        self.seen_non_dirs.insert(rel);
    }

    /// Validate and record a symlink entry against all previously observed symlinks.
    pub(crate) fn validate_and_record_symlink(
        &mut self,
        rel: RelPath,
        target: &str,
        limits: &CasLimits,
        git_policy: GitDirPolicy,
    ) -> Result<()> {
        validate_virtual_symlink(
            &rel,
            target,
            &self.seen_symlinks,
            limits.max_symlink_depth,
            git_policy,
        )?;
        self.seen_symlinks.insert(rel.clone(), target.to_owned());
        self.seen_non_dirs.insert(rel);
        Ok(())
    }
}

/// Validate a complete flattened workspace tree (catches forward-referenced symlink chains too).
pub(crate) fn validate_complete_tree(
    entries: &BTreeMap<RelPath, FlatEntry>,
    limits: &CasLimits,
    git_policy: GitDirPolicy,
) -> Result<()> {
    if entries.len() > usize::try_from(limits.max_files).unwrap_or(usize::MAX) {
        return Err(CasError::LimitExceeded(format!(
            "tree entry count {} exceeds max_files ({})",
            entries.len(),
            limits.max_files
        )));
    }

    let mut symlinks: BTreeMap<RelPath, String> = BTreeMap::new();
    let mut non_dirs: BTreeSet<RelPath> = BTreeSet::new();

    for (path, entry) in entries {
        validate_rel_path_policy(path, limits, git_policy)?;
        match entry {
            FlatEntry::File { size, .. } => {
                if *size > limits.max_file_bytes {
                    return Err(CasError::LimitExceeded(format!(
                        "file {path} size {size} exceeds max_file_bytes ({})",
                        limits.max_file_bytes
                    )));
                }
                non_dirs.insert(path.clone());
            }
            FlatEntry::Symlink { target } => {
                symlinks.insert(path.clone(), target.clone());
                non_dirs.insert(path.clone());
            }
            FlatEntry::Dir { .. } => {}
        }
    }

    for path in entries.keys() {
        let mut cur = path.parent();
        while let Some(anc) = cur {
            if symlinks.contains_key(&anc) {
                return Err(CasError::UnsafePath(format!(
                    "{path} traverses symlink ancestor {anc}"
                )));
            }
            if non_dirs.contains(&anc) {
                return Err(CasError::UnsafePath(format!(
                    "ancestor {anc} of {path} is not a directory"
                )));
            }
            cur = anc.parent();
        }
    }

    for (link_path, target) in &symlinks {
        validate_virtual_symlink(
            link_path,
            target,
            &symlinks,
            limits.max_symlink_depth,
            git_policy,
        )?;
    }

    Ok(())
}

/// Validate a symlink target virtually against a map of known workspace symlinks.
pub(crate) fn validate_virtual_symlink(
    link_path: &RelPath,
    target: &str,
    symlinks: &BTreeMap<RelPath, String>,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    if target.is_empty() {
        return Err(CasError::UnsafePath(format!(
            "empty symlink target for {link_path}"
        )));
    }
    if target.contains('\0') {
        return Err(CasError::UnsafePath(format!(
            "NUL byte in symlink target for {link_path}"
        )));
    }
    let target_path = Path::new(target);
    if target_path.is_absolute() {
        return Err(CasError::UnsafePath(format!(
            "absolute symlink target rejected: {link_path} -> {target}"
        )));
    }

    let mut stack: Vec<String> = link_path
        .parent()
        .map(|p| p.segments().map(str::to_owned).collect())
        .unwrap_or_default();

    resolve_virtual_components(
        &mut stack,
        link_path,
        target_path,
        symlinks,
        0,
        max_depth,
        git_policy,
    )?;

    if git_policy == GitDirPolicy::Protect
        && stack.iter().any(|seg| seg.eq_ignore_ascii_case(".git"))
    {
        return Err(CasError::ProtectedPath(format!(
            "symlink {link_path} -> {target} resolves into protected .git path"
        )));
    }

    Ok(())
}

fn resolve_virtual_components(
    stack: &mut Vec<String>,
    link_path: &RelPath,
    target: &Path,
    symlinks: &BTreeMap<RelPath, String>,
    depth: usize,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    if depth > max_depth {
        return Err(CasError::UnsafePath(format!(
            "symlink resolution depth exceeded ({max_depth}) for {link_path}"
        )));
    }

    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                let seg = part.to_str().ok_or_else(|| {
                    CasError::UnsafePath(format!("non-UTF-8 symlink target for {link_path}"))
                })?;
                if git_policy == GitDirPolicy::Protect && seg.eq_ignore_ascii_case(".git") {
                    return Err(CasError::ProtectedPath(format!(
                        "symlink {link_path} -> {} traverses protected .git component",
                        target.display()
                    )));
                }
                stack.push(seg.to_owned());
                let cur_str = stack.join("/");
                if let Ok(cur_rel) = RelPath::parse(&cur_str)
                    && let Some(next_target) = symlinks.get(&cur_rel)
                {
                    stack.pop();
                    resolve_virtual_components(
                        stack,
                        link_path,
                        Path::new(next_target),
                        symlinks,
                        depth + 1,
                        max_depth,
                        git_policy,
                    )?;
                }
            }
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(CasError::UnsafePath(format!(
                        "symlink {link_path} -> {} escapes workspace root",
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CasError::UnsafePath(format!(
                    "absolute symlink target rejected: {link_path} -> {}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

//! Merkle-accelerated tree diffing across CAS workspace trees.

use std::collections::BTreeSet;

use crate::error::Result;
use crate::object::{FlatEntry, NodeEntry};
use crate::store::WorkspaceStore;
use crate::types::{Digest, RelPath};

/// Single entry difference between a base tree and a target tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffEntry {
    /// Entry exists in target tree only.
    Added {
        /// Workspace-relative path.
        path: RelPath,
        /// Target entry.
        entry: FlatEntry,
    },
    /// Entry existed in base tree and was removed in target tree.
    Deleted {
        /// Workspace-relative path.
        path: RelPath,
        /// Base entry.
        previous: FlatEntry,
    },
    /// Entry kept the same kind (`file`, `symlink`, or `dir`) but changed content, target, or mode.
    Modified {
        /// Workspace-relative path.
        path: RelPath,
        /// Base entry.
        previous: FlatEntry,
        /// Target entry.
        current: FlatEntry,
    },
    /// Entry changed kind (for example regular file replaced by symlink or directory).
    TypeChanged {
        /// Workspace-relative path.
        path: RelPath,
        /// Base entry.
        previous: FlatEntry,
        /// Target entry.
        current: FlatEntry,
    },
}

impl DiffEntry {
    /// Return the workspace-relative path affected by this diff entry.
    #[must_use]
    pub const fn path(&self) -> &RelPath {
        match self {
            Self::Added { path, .. }
            | Self::Deleted { path, .. }
            | Self::Modified { path, .. }
            | Self::TypeChanged { path, .. } => path,
        }
    }
}

/// Summary counters for a [`TreeDiff`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiffStats {
    /// Entries added in target.
    pub added: u64,
    /// Entries deleted from base.
    pub deleted: u64,
    /// Entries modified in place.
    pub modified: u64,
    /// Entries that changed kind.
    pub type_changed: u64,
    /// Subtrees skipped in `O(1)` because their Merkle tree digests matched.
    pub skipped_subtrees: u64,
}

/// Structured, deterministic diff between two CAS workspace trees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeDiff {
    /// Digest of the base tree.
    pub base_tree: Digest,
    /// Digest of the target tree.
    pub target_tree: Digest,
    /// Sorted list of changes between base and target.
    pub entries: Vec<DiffEntry>,
    /// Summary statistics.
    pub stats: DiffStats,
}

impl TreeDiff {
    /// Return `true` when both trees are identical.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl WorkspaceStore {
    /// Compute a Merkle-accelerated diff between `base_tree` and `target_tree`.
    ///
    /// Unchanged subdirectories are skipped in `O(1)` via child [`Digest`] equality without
    /// reading their descendants from disk.
    ///
    /// # Errors
    ///
    /// Returns [`crate::CasError::ObjectNotFound`] or [`crate::CasError::CorruptObject`] if
    /// referenced tree nodes are missing or corrupt.
    pub fn diff_trees(&self, base_tree: Digest, target_tree: Digest) -> Result<TreeDiff> {
        let mut entries = Vec::new();
        let mut stats = DiffStats::default();

        if base_tree == target_tree {
            stats.skipped_subtrees = 1;
            return Ok(TreeDiff {
                base_tree,
                target_tree,
                entries,
                stats,
            });
        }

        self.diff_tree_nodes(base_tree, target_tree, None, &mut entries, &mut stats)?;
        entries.sort_by(|a, b| a.path().cmp(b.path()));
        Ok(TreeDiff {
            base_tree,
            target_tree,
            entries,
            stats,
        })
    }

    fn diff_tree_nodes(
        &self,
        base_digest: Digest,
        target_digest: Digest,
        prefix: Option<&RelPath>,
        out: &mut Vec<DiffEntry>,
        stats: &mut DiffStats,
    ) -> Result<()> {
        let base_node = self.objects().get_tree(base_digest)?;
        let target_node = self.objects().get_tree(target_digest)?;

        let all_keys: BTreeSet<&str> = base_node
            .entries
            .keys()
            .chain(target_node.entries.keys())
            .map(String::as_str)
            .collect();

        for name in all_keys {
            let path = match prefix {
                Some(p) => p.join_segment(name)?,
                None => RelPath::parse(name)?,
            };
            match (base_node.entries.get(name), target_node.entries.get(name)) {
                (None, Some(new_entry)) => {
                    self.emit_subtree_added(&path, new_entry, out, stats)?;
                }
                (Some(old_entry), None) => {
                    self.emit_subtree_deleted(&path, old_entry, out, stats)?;
                }
                (Some(old_entry), Some(new_entry)) => {
                    self.diff_entry_pair(&path, old_entry, new_entry, out, stats)?;
                }
                (None, None) => {}
            }
        }
        Ok(())
    }

    fn diff_entry_pair(
        &self,
        path: &RelPath,
        old_entry: &NodeEntry,
        new_entry: &NodeEntry,
        out: &mut Vec<DiffEntry>,
        stats: &mut DiffStats,
    ) -> Result<()> {
        match (old_entry, new_entry) {
            (NodeEntry::Dir { tree: t1, mode: m1 }, NodeEntry::Dir { tree: t2, mode: m2 }) => {
                if m1 != m2 {
                    out.push(DiffEntry::Modified {
                        path: path.clone(),
                        previous: FlatEntry::Dir { mode: *m1 },
                        current: FlatEntry::Dir { mode: *m2 },
                    });
                    stats.modified = stats.modified.saturating_add(1);
                }
                if t1 == t2 {
                    stats.skipped_subtrees = stats.skipped_subtrees.saturating_add(1);
                } else {
                    self.diff_tree_nodes(*t1, *t2, Some(path), out, stats)?;
                }
            }
            (
                NodeEntry::File {
                    digest: d1,
                    size: s1,
                    mode: m1,
                },
                NodeEntry::File {
                    digest: d2,
                    size: s2,
                    mode: m2,
                },
            ) => {
                if d1 != d2 || m1 != m2 {
                    out.push(DiffEntry::Modified {
                        path: path.clone(),
                        previous: FlatEntry::File {
                            digest: *d1,
                            size: *s1,
                            mode: *m1,
                        },
                        current: FlatEntry::File {
                            digest: *d2,
                            size: *s2,
                            mode: *m2,
                        },
                    });
                    stats.modified = stats.modified.saturating_add(1);
                }
            }
            (NodeEntry::Symlink { target: t1 }, NodeEntry::Symlink { target: t2 }) => {
                if t1 != t2 {
                    out.push(DiffEntry::Modified {
                        path: path.clone(),
                        previous: FlatEntry::Symlink { target: t1.clone() },
                        current: FlatEntry::Symlink { target: t2.clone() },
                    });
                    stats.modified = stats.modified.saturating_add(1);
                }
            }
            (old, new) => {
                out.push(DiffEntry::TypeChanged {
                    path: path.clone(),
                    previous: node_to_flat(old),
                    current: node_to_flat(new),
                });
                stats.type_changed = stats.type_changed.saturating_add(1);
                if let NodeEntry::Dir { tree, .. } = old {
                    self.emit_children_deleted(*tree, path, out, stats)?;
                }
                if let NodeEntry::Dir { tree, .. } = new {
                    self.emit_children_added(*tree, path, out, stats)?;
                }
            }
        }
        Ok(())
    }

    fn emit_subtree_added(
        &self,
        path: &RelPath,
        entry: &NodeEntry,
        out: &mut Vec<DiffEntry>,
        stats: &mut DiffStats,
    ) -> Result<()> {
        out.push(DiffEntry::Added {
            path: path.clone(),
            entry: node_to_flat(entry),
        });
        stats.added = stats.added.saturating_add(1);
        if let NodeEntry::Dir { tree, .. } = entry {
            self.emit_children_added(*tree, path, out, stats)?;
        }
        Ok(())
    }

    fn emit_children_added(
        &self,
        tree_digest: Digest,
        prefix: &RelPath,
        out: &mut Vec<DiffEntry>,
        stats: &mut DiffStats,
    ) -> Result<()> {
        let node = self.objects().get_tree(tree_digest)?;
        for (name, child) in &node.entries {
            let child_path = prefix.join_segment(name)?;
            self.emit_subtree_added(&child_path, child, out, stats)?;
        }
        Ok(())
    }

    fn emit_subtree_deleted(
        &self,
        path: &RelPath,
        entry: &NodeEntry,
        out: &mut Vec<DiffEntry>,
        stats: &mut DiffStats,
    ) -> Result<()> {
        out.push(DiffEntry::Deleted {
            path: path.clone(),
            previous: node_to_flat(entry),
        });
        stats.deleted = stats.deleted.saturating_add(1);
        if let NodeEntry::Dir { tree, .. } = entry {
            self.emit_children_deleted(*tree, path, out, stats)?;
        }
        Ok(())
    }

    fn emit_children_deleted(
        &self,
        tree_digest: Digest,
        prefix: &RelPath,
        out: &mut Vec<DiffEntry>,
        stats: &mut DiffStats,
    ) -> Result<()> {
        let node = self.objects().get_tree(tree_digest)?;
        for (name, child) in &node.entries {
            let child_path = prefix.join_segment(name)?;
            self.emit_subtree_deleted(&child_path, child, out, stats)?;
        }
        Ok(())
    }
}

fn node_to_flat(entry: &NodeEntry) -> FlatEntry {
    match entry {
        NodeEntry::File { digest, size, mode } => FlatEntry::File {
            digest: *digest,
            size: *size,
            mode: *mode,
        },
        NodeEntry::Symlink { target } => FlatEntry::Symlink {
            target: target.clone(),
        },
        NodeEntry::Dir { mode, .. } => FlatEntry::Dir { mode: *mode },
    }
}

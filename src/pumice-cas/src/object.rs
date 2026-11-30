//! Sharded SHA-256 content-addressed object store (`blobs`, `trees`, `commits`) and GC.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::{CasError, Result};
use crate::types::{Digest, EntryMode, RelPath, validate_segment};

static OBJ_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Advisory `flock` guard synchronizing concurrent CAS writers (`LOCK_SH`) against GC (`LOCK_EX`).
///
/// Each acquisition opens a fresh file description on `<store_root>/.store.lock` so locking
/// works across both threads within a process and independent host processes without `unsafe`.
#[derive(Debug)]
pub(crate) struct StoreLockGuard {
    _file: File,
}

/// Result of writing an object into [`ObjectStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteStatus {
    /// Object was newly persisted to disk.
    Created,
    /// Object already existed on disk (deduplicated).
    Existing,
}

/// Entry inside a single hierarchical Merkle directory [`TreeNode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeEntry {
    /// Regular file backed by an immutable blob digest.
    File {
        /// SHA-256 digest of the file's raw bytes.
        digest: Digest,
        /// Byte length of the file.
        size: u64,
        /// Masked POSIX permission bits (`0o000..=0o777`).
        mode: EntryMode,
    },
    /// Workspace-relative symbolic link.
    Symlink {
        /// Validated relative symlink target.
        target: String,
    },
    /// Subdirectory referencing a child [`TreeNode`] by digest.
    Dir {
        /// SHA-256 digest of the child [`TreeNode`].
        tree: Digest,
        /// Masked POSIX permission bits (`0o000..=0o777`).
        mode: EntryMode,
    },
}

/// Canonical Merkle tree node representing a single workspace directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode {
    /// Sorted map from validated single path segment to child entry.
    pub entries: BTreeMap<String, NodeEntry>,
}

/// Flattened entry in a workspace tree (used for diffs, manifests, sync, and merge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlatEntry {
    /// Regular file entry.
    File {
        /// SHA-256 digest of the file's raw bytes.
        digest: Digest,
        /// Byte length of the file.
        size: u64,
        /// Masked POSIX permission bits (`0o000..=0o777`).
        mode: EntryMode,
    },
    /// Relative symbolic link entry.
    Symlink {
        /// Validated relative symlink target.
        target: String,
    },
    /// Directory entry (preserves empty directories and directory permissions).
    Dir {
        /// Masked POSIX permission bits (`0o000..=0o777`).
        mode: EntryMode,
    },
}

impl FlatEntry {
    /// Return the blob digest if this entry is a regular file.
    #[must_use]
    pub const fn file_digest(&self) -> Option<Digest> {
        match self {
            Self::File { digest, .. } => Some(*digest),
            Self::Symlink { .. } | Self::Dir { .. } => None,
        }
    }

    /// Return the byte size if this entry is a regular file, or `0` otherwise.
    #[must_use]
    pub const fn file_size(&self) -> u64 {
        match self {
            Self::File { size, .. } => *size,
            Self::Symlink { .. } | Self::Dir { .. } => 0,
        }
    }

    /// Return a discriminant tag string for type-change comparisons.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::File { .. } => "file",
            Self::Symlink { .. } => "symlink",
            Self::Dir { .. } => "dir",
        }
    }
}

/// Immutable commit object pointing to a workspace root [`TreeNode`] and parent commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    /// Digest of the root [`TreeNode`].
    pub tree: Digest,
    /// Parent commit digests (empty for root commits, 1 for normal, 2 for merges).
    pub parents: Vec<Digest>,
    /// Human-readable commit message.
    pub message: String,
    /// Optional author identifier.
    pub author: Option<String>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// Structured metadata (for example `sandbox_id`, `checkpoint_id`, `git_head`).
    pub metadata: BTreeMap<String, String>,
}

/// Summary statistics returned by mark-and-sweep garbage collection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcStats {
    /// Live blobs retained.
    pub kept_blobs: u64,
    /// Live tree nodes retained.
    pub kept_trees: u64,
    /// Live commits retained.
    pub kept_commits: u64,
    /// Unreferenced blobs removed.
    pub pruned_blobs: u64,
    /// Unreferenced tree nodes removed.
    pub pruned_trees: u64,
    /// Unreferenced commits removed.
    pub pruned_commits: u64,
    /// Total bytes freed on disk across all pruned objects.
    pub reclaimed_bytes: u64,
}

/// Sharded, crash-safe SHA-256 content-addressed object store on the host filesystem.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    /// Open or initialize an [`ObjectStore`] at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] if the directory layout cannot be created.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        for sub in [
            "objects/blobs",
            "objects/trees",
            "objects/commits",
            "refs/branches",
            "tmp",
        ] {
            let dir = root.join(sub);
            fs::create_dir_all(&dir)
                .map_err(|e| CasError::io(format!("create CAS dir {}", dir.display()), e))?;
        }
        Ok(Self { root })
    }

    /// Return the root directory path of the CAS store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Acquire a shared advisory store lock (allows concurrent writers, blocks [`Self::gc`]).
    pub(crate) fn lock_shared(&self) -> Result<StoreLockGuard> {
        let file = self.open_lock_file()?;
        file.lock_shared()
            .map_err(|e| CasError::io("acquire shared CAS store lock", e))?;
        Ok(StoreLockGuard { _file: file })
    }

    /// Acquire an exclusive advisory store lock (used by [`Self::gc`] to prevent racing writers).
    pub(crate) fn lock_exclusive(&self) -> Result<StoreLockGuard> {
        let file = self.open_lock_file()?;
        file.lock()
            .map_err(|e| CasError::io("acquire exclusive CAS store lock", e))?;
        Ok(StoreLockGuard { _file: file })
    }

    fn open_lock_file(&self) -> Result<File> {
        let lock_path = self.root.join(".store.lock");
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| CasError::io(format!("open CAS lockfile {}", lock_path.display()), e))
    }

    /// Store raw blob bytes, returning its SHA-256 [`Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] if persisting the object fails.
    pub fn put_blob(&self, data: &[u8]) -> Result<Digest> {
        let _lock = self.lock_shared()?;
        let (digest, _) = self.put_blob_with_status_unlocked(data)?;
        Ok(digest)
    }

    /// Store raw blob bytes and report whether it was newly created or deduplicated.
    ///
    /// Caller must hold at least a shared store lock.
    pub(crate) fn put_blob_with_status_unlocked(
        &self,
        data: &[u8],
    ) -> Result<(Digest, WriteStatus)> {
        let digest = Digest::from_bytes(data);
        let status = self.write_object("blobs", digest, data)?;
        Ok((digest, status))
    }

    /// Return whether a blob with `digest` exists on disk.
    #[must_use]
    pub fn has_blob(&self, digest: Digest) -> bool {
        self.object_path("blobs", digest).is_file()
    }

    /// Verify a blob exists on disk as a non-symlink regular file and return its byte size.
    ///
    /// Caller must hold at least a shared store lock.
    pub(crate) fn blob_size_unlocked(&self, digest: Digest) -> Result<u64> {
        let path = self.object_path("blobs", digest);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(CasError::UnsafePath(format!(
                        "blob object {} is not a regular file",
                        path.display()
                    )));
                }
                Ok(meta.len())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(CasError::ObjectNotFound {
                kind: "blob",
                digest: digest.to_hex(),
            }),
            Err(e) => Err(CasError::io(
                format!("stat blob object {}", path.display()),
                e,
            )),
        }
    }

    /// Read and SHA-256 verify a blob from disk.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] if missing or [`CasError::CorruptObject`] if tampered.
    pub fn get_blob(&self, digest: Digest) -> Result<Vec<u8>> {
        self.read_verified_object("blobs", "blob", digest)
    }

    /// Store a canonical [`TreeNode`] and return its SHA-256 [`Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Serialization`] or [`CasError::Io`] on failure.
    pub fn put_tree(&self, node: &TreeNode) -> Result<Digest> {
        let _lock = self.lock_shared()?;
        self.put_tree_unlocked(node)
    }

    /// Persist a [`TreeNode`] while the caller already holds a store lock.
    pub(crate) fn put_tree_unlocked(&self, node: &TreeNode) -> Result<Digest> {
        let encoded = serde_json::to_vec(node)?;
        let digest = Digest::from_bytes(&encoded);
        let _ = self.write_object("trees", digest, &encoded)?;
        Ok(digest)
    }

    /// Store and return the canonical empty workspace tree digest.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] on failure.
    pub fn empty_tree(&self) -> Result<Digest> {
        let _lock = self.lock_shared()?;
        self.empty_tree_unlocked()
    }

    /// Persist and return the empty tree digest while the caller already holds a store lock.
    pub(crate) fn empty_tree_unlocked(&self) -> Result<Digest> {
        self.put_tree_unlocked(&TreeNode::default())
    }

    /// Read and SHA-256 verify a [`TreeNode`] from disk.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or
    /// [`CasError::Serialization`] on failure.
    pub fn get_tree(&self, digest: Digest) -> Result<TreeNode> {
        let bytes = self.read_verified_object("trees", "tree", digest)?;
        let node: TreeNode = serde_json::from_slice(&bytes)?;
        for name in node.entries.keys() {
            validate_segment(name, name)?;
        }
        Ok(node)
    }

    /// Store a canonical [`Commit`] and return its SHA-256 [`Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Serialization`] or [`CasError::Io`] on failure.
    pub fn put_commit(&self, commit: &Commit) -> Result<Digest> {
        let _lock = self.lock_shared()?;
        self.put_commit_unlocked(commit)
    }

    /// Persist a [`Commit`] while the caller already holds a store lock.
    pub(crate) fn put_commit_unlocked(&self, commit: &Commit) -> Result<Digest> {
        let encoded = serde_json::to_vec(commit)?;
        let digest = Digest::from_bytes(&encoded);
        let _ = self.write_object("commits", digest, &encoded)?;
        Ok(digest)
    }

    /// Read and SHA-256 verify a [`Commit`] from disk.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or
    /// [`CasError::Serialization`] on failure.
    pub fn get_commit(&self, digest: Digest) -> Result<Commit> {
        let bytes = self.read_verified_object("commits", "commit", digest)?;
        let commit: Commit = serde_json::from_slice(&bytes)?;
        Ok(commit)
    }

    /// Build and persist a hierarchical Merkle tree from a flat sorted entry map.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::UnsafePath`] if a path nests under a non-directory entry, or
    /// [`CasError::Io`] on storage failure.
    pub fn write_tree_from_flat(&self, flat: &BTreeMap<RelPath, FlatEntry>) -> Result<Digest> {
        let _lock = self.lock_shared()?;
        self.write_tree_from_flat_unlocked(flat)
    }

    /// Build and persist a hierarchical Merkle tree while the caller already holds a store lock.
    pub(crate) fn write_tree_from_flat_unlocked(
        &self,
        flat: &BTreeMap<RelPath, FlatEntry>,
    ) -> Result<Digest> {
        let mut root = DirBuilder::new(EntryMode::dir_default());
        for (path, entry) in flat {
            let segments: Vec<&str> = path.segments().collect();
            root.insert(&segments, entry.clone(), path)?;
        }
        root.persist(self)
    }

    /// Flatten a hierarchical Merkle tree into a deterministic sorted map of [`RelPath`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or [`CasError::Io`] on
    /// failure.
    pub fn flatten_tree(&self, root_tree: Digest) -> Result<BTreeMap<RelPath, FlatEntry>> {
        let mut out = BTreeMap::new();
        self.flatten_tree_rec(root_tree, None, &mut out)?;
        Ok(out)
    }

    fn flatten_tree_rec(
        &self,
        tree_digest: Digest,
        prefix: Option<&RelPath>,
        out: &mut BTreeMap<RelPath, FlatEntry>,
    ) -> Result<()> {
        let node = self.get_tree(tree_digest)?;
        for (name, entry) in node.entries {
            let path = match prefix {
                Some(p) => p.join_segment(&name)?,
                None => RelPath::parse(&name)?,
            };
            match entry {
                NodeEntry::File { digest, size, mode } => {
                    out.insert(path, FlatEntry::File { digest, size, mode });
                }
                NodeEntry::Symlink { target } => {
                    out.insert(path, FlatEntry::Symlink { target });
                }
                NodeEntry::Dir { tree, mode } => {
                    out.insert(path.clone(), FlatEntry::Dir { mode });
                    self.flatten_tree_rec(tree, Some(&path), out)?;
                }
            }
        }
        Ok(())
    }

    /// Mark-and-sweep garbage collection over `objects/{blobs,trees,commits}`.
    ///
    /// Acquires an exclusive advisory store lock so concurrent writers cannot have in-flight
    /// objects pruned before advancing branch references.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] if a root references a missing object, or
    /// [`CasError::Io`] on filesystem errors.
    pub fn gc(&self, commit_roots: &[Digest], tree_roots: &[Digest]) -> Result<GcStats> {
        let _lock = self.lock_exclusive()?;
        self.gc_unlocked(commit_roots, tree_roots)
    }

    /// Run mark-and-sweep GC while the caller already holds the exclusive store lock.
    pub(crate) fn gc_unlocked(
        &self,
        commit_roots: &[Digest],
        tree_roots: &[Digest],
    ) -> Result<GcStats> {
        let mut live_commits: BTreeSet<Digest> = BTreeSet::new();
        let mut live_trees: BTreeSet<Digest> = BTreeSet::new();
        let mut live_blobs: BTreeSet<Digest> = BTreeSet::new();

        let mut commit_queue: VecDeque<Digest> = commit_roots.iter().copied().collect();
        let mut tree_queue: VecDeque<Digest> = tree_roots.iter().copied().collect();

        while let Some(cid) = commit_queue.pop_front() {
            if !live_commits.insert(cid) {
                continue;
            }
            let commit = self.get_commit(cid)?;
            tree_queue.push_back(commit.tree);
            for parent in commit.parents {
                if !live_commits.contains(&parent) {
                    commit_queue.push_back(parent);
                }
            }
        }

        while let Some(tid) = tree_queue.pop_front() {
            if !live_trees.insert(tid) {
                continue;
            }
            let node = self.get_tree(tid)?;
            for entry in node.entries.values() {
                match entry {
                    NodeEntry::File { digest, .. } => {
                        live_blobs.insert(*digest);
                    }
                    NodeEntry::Dir { tree, .. } => {
                        if !live_trees.contains(tree) {
                            tree_queue.push_back(*tree);
                        }
                    }
                    NodeEntry::Symlink { .. } => {}
                }
            }
        }

        let (pruned_blobs, bytes_blobs) = self.sweep_category("blobs", &live_blobs)?;
        let (pruned_trees, bytes_trees) = self.sweep_category("trees", &live_trees)?;
        let (pruned_commits, bytes_commits) = self.sweep_category("commits", &live_commits)?;

        Ok(GcStats {
            kept_blobs: u64::try_from(live_blobs.len()).unwrap_or(u64::MAX),
            kept_trees: u64::try_from(live_trees.len()).unwrap_or(u64::MAX),
            kept_commits: u64::try_from(live_commits.len()).unwrap_or(u64::MAX),
            pruned_blobs,
            pruned_trees,
            pruned_commits,
            reclaimed_bytes: bytes_blobs
                .saturating_add(bytes_trees)
                .saturating_add(bytes_commits),
        })
    }

    fn sweep_category(&self, subdir: &str, live: &BTreeSet<Digest>) -> Result<(u64, u64)> {
        let base = self.root.join("objects").join(subdir);
        let mut pruned: u64 = 0;
        let mut reclaimed: u64 = 0;

        let shards = match fs::read_dir(&base) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
            Err(e) => return Err(CasError::io(format!("read_dir {}", base.display()), e)),
        };

        for shard_res in shards {
            let shard_entry =
                shard_res.map_err(|e| CasError::io(format!("read shard {}", base.display()), e))?;
            let shard_path = shard_entry.path();
            let shard_meta = fs::symlink_metadata(&shard_path)
                .map_err(|e| CasError::io(format!("stat shard {}", shard_path.display()), e))?;
            if !shard_meta.is_dir() || shard_meta.file_type().is_symlink() {
                continue;
            }
            let Some(prefix) = shard_entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if prefix.len() != 2 {
                continue;
            }

            let items = fs::read_dir(&shard_path)
                .map_err(|e| CasError::io(format!("read_dir {}", shard_path.display()), e))?;
            for item_res in items {
                let item = item_res.map_err(|e| {
                    CasError::io(format!("read object entry {}", shard_path.display()), e)
                })?;
                let item_path = item.path();
                let Some(rest) = item.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let full_hex = format!("{prefix}{rest}");
                let Ok(digest) = Digest::from_hex(&full_hex) else {
                    continue;
                };
                if !live.contains(&digest) {
                    let meta = match fs::symlink_metadata(&item_path) {
                        Ok(m) => m,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(CasError::io(
                                format!("stat object {}", item_path.display()),
                                e,
                            ));
                        }
                    };
                    let size = meta.len();
                    match fs::remove_file(&item_path) {
                        Ok(()) => {
                            pruned = pruned.saturating_add(1);
                            reclaimed = reclaimed.saturating_add(size);
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(CasError::io(
                                format!("prune object {}", item_path.display()),
                                e,
                            ));
                        }
                    }
                }
            }
        }

        Ok((pruned, reclaimed))
    }

    fn object_path(&self, subdir: &str, digest: Digest) -> PathBuf {
        let (prefix, rest) = digest.shard_parts();
        self.root
            .join("objects")
            .join(subdir)
            .join(prefix)
            .join(rest)
    }

    fn write_object(&self, subdir: &str, digest: Digest, data: &[u8]) -> Result<WriteStatus> {
        let dest = self.object_path(subdir, digest);
        if dest.is_file() {
            return Ok(WriteStatus::Existing);
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| CasError::io(format!("create shard dir {}", parent.display()), e))?;
        }

        let seq = OBJ_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .root
            .join("tmp")
            .join(format!("obj-{}-{seq}", std::process::id()));

        let res = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)
                .map_err(|e| {
                    CasError::io(format!("create temp object {}", tmp_path.display()), e)
                })?;
            file.write_all(data).map_err(|e| {
                CasError::io(format!("write temp object {}", tmp_path.display()), e)
            })?;
            drop(file);

            fs::rename(&tmp_path, &dest).map_err(|e| {
                CasError::io(
                    format!("rename object {} -> {}", tmp_path.display(), dest.display()),
                    e,
                )
            })?;
            Ok(())
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res?;
        Ok(WriteStatus::Created)
    }

    fn read_verified_object(
        &self,
        subdir: &str,
        kind: &'static str,
        digest: Digest,
    ) -> Result<Vec<u8>> {
        let path = self.object_path(subdir, digest);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CasError::ObjectNotFound {
                    kind,
                    digest: digest.to_hex(),
                });
            }
            Err(e) => {
                return Err(CasError::io(
                    format!("open {kind} object {}", path.display()),
                    e,
                ));
            }
        };
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|e| CasError::io(format!("read {kind} object {}", path.display()), e))?;
        let actual = Digest::from_bytes(&data);
        if actual != digest {
            return Err(CasError::CorruptObject {
                kind,
                expected: digest.to_hex(),
                actual: actual.to_hex(),
            });
        }
        Ok(data)
    }
}

enum BuilderChild {
    File {
        digest: Digest,
        size: u64,
        mode: EntryMode,
    },
    Symlink {
        target: String,
    },
    Dir(DirBuilder),
}

struct DirBuilder {
    mode: EntryMode,
    children: BTreeMap<String, BuilderChild>,
}

impl DirBuilder {
    fn new(mode: EntryMode) -> Self {
        Self {
            mode,
            children: BTreeMap::new(),
        }
    }

    fn insert(&mut self, segments: &[&str], entry: FlatEntry, full: &RelPath) -> Result<()> {
        let Some((&first, rest)) = segments.split_first() else {
            return Err(CasError::InvalidPath(full.as_str().to_owned()));
        };
        if rest.is_empty() {
            match entry {
                FlatEntry::File { digest, size, mode } => {
                    if matches!(self.children.get(first), Some(BuilderChild::Dir(_))) {
                        return Err(CasError::UnsafePath(format!(
                            "file conflicts with existing directory at {full}"
                        )));
                    }
                    self.children
                        .insert(first.to_owned(), BuilderChild::File { digest, size, mode });
                }
                FlatEntry::Symlink { target } => {
                    if matches!(self.children.get(first), Some(BuilderChild::Dir(_))) {
                        return Err(CasError::UnsafePath(format!(
                            "symlink conflicts with existing directory at {full}"
                        )));
                    }
                    self.children
                        .insert(first.to_owned(), BuilderChild::Symlink { target });
                }
                FlatEntry::Dir { mode } => match self.children.get_mut(first) {
                    Some(BuilderChild::Dir(dir)) => dir.mode = mode,
                    Some(_) => {
                        return Err(CasError::UnsafePath(format!(
                            "directory conflicts with non-directory at {full}"
                        )));
                    }
                    None => {
                        self.children
                            .insert(first.to_owned(), BuilderChild::Dir(DirBuilder::new(mode)));
                    }
                },
            }
            return Ok(());
        }

        let child_dir = match self
            .children
            .entry(first.to_owned())
            .or_insert_with(|| BuilderChild::Dir(DirBuilder::new(EntryMode::dir_default())))
        {
            BuilderChild::Dir(dir) => dir,
            BuilderChild::File { .. } | BuilderChild::Symlink { .. } => {
                return Err(CasError::UnsafePath(format!(
                    "path {full} nests under non-directory {first}"
                )));
            }
        };
        child_dir.insert(rest, entry, full)
    }

    fn persist(self, store: &ObjectStore) -> Result<Digest> {
        let mut entries = BTreeMap::new();
        for (name, child) in self.children {
            let node_entry = match child {
                BuilderChild::File { digest, size, mode } => NodeEntry::File { digest, size, mode },
                BuilderChild::Symlink { target } => NodeEntry::Symlink { target },
                BuilderChild::Dir(dir) => {
                    let mode = dir.mode;
                    let tree = dir.persist(store)?;
                    NodeEntry::Dir { tree, mode }
                }
            };
            entries.insert(name, node_entry);
        }
        store.put_tree_unlocked(&TreeNode { entries })
    }
}

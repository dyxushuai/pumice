//! Host-side content-addressed storage (CAS) workspace coordinator for `pumiced` (ADR-0003).
//!
//! Keeps FUSE completely out of the microVM guest execution hot path: all workspace snapshotting,
//! O(1) branching, diff/unified-patch rendering, incremental content-hash delta export, and safe
//! drift-checked host/Git merge-back run strictly on the host control plane via [`pumice_cas`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use pumice_cas::{
    AllowDirtyWorktree, BranchName, CasError, Commit, CommitOptions, Compression, DiffEntry,
    Digest, DriftPolicy, DriftReason, FlatEntry, GitDirPolicy, GitMergeMode, HostDriftConflict,
    IngestOptions, MergeBackOptions, RelPath, TreeDiff, UnifiedDiffOptions, WorkspaceStore,
    inspect_git_repo,
};
use pumice_proto::v1::{
    CopyFormat as ProtoCopyFormat, DeleteWorkspaceBranchRequest, DeleteWorkspaceBranchResponse,
    DiffWorkspaceRequest, DiffWorkspaceResponse, ForkWorkspaceBranchRequest,
    ForkWorkspaceBranchResponse, ListWorkspaceBranchesResponse, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, SandboxWorkspaceInfo, SnapshotWorkspaceRequest,
    SnapshotWorkspaceResponse, SyncWorkspaceFromSandboxResponse, SyncWorkspaceToSandboxResponse,
    WorkspaceBranchInfo, WorkspaceCommitInfo, WorkspaceConfig, WorkspaceDiffEntry,
    WorkspaceDiffKind, WorkspaceDiffStats, WorkspaceDriftEntry, WorkspaceDriftPolicy,
    WorkspaceGitMergeMode, run_command_event,
};
use pumice_proto::wire::CopyFormat as WireCopyFormat;
use tokio::sync::mpsc;

use crate::archive::{ExtractLimits, validate_guest_path};
use crate::console_client::COPY_CHUNK_SIZE;
use crate::sandbox::SandboxManager;
use crate::sandbox_state::{RunCommandParams, SandboxError};

/// Default guest path where CAS workspaces are synced when `guest_path` / `mount_path` is omitted.
pub const DEFAULT_WORKSPACE_GUEST_PATH: &str = "/workspace";

/// Validated workspace attachment specification extracted from [`WorkspaceConfig`] before VM boot.
#[derive(Debug, Clone)]
pub struct ValidatedWorkspaceSpec {
    /// Optional host directory or Git worktree to snapshot on creation/fork.
    pub host_repo_path: Option<PathBuf>,
    /// Target CAS branch name (if `None`, daemon derives `ws-<sandbox_id>`).
    pub branch: Option<BranchName>,
    /// Validated non-root guest path where the workspace tree is synced.
    pub mount_path: String,
    /// Whether to capture Git repository metadata (`HEAD`, branch, clean state) when snapshotting.
    pub git_repo: bool,
}

/// Prepared tar.gz payload and optional tombstone deletions for syncing a workspace into a sandbox.
#[derive(Debug)]
pub struct PreparedWorkspacePush {
    /// Target CAS branch name.
    pub branch: String,
    /// Target CAS commit digest (hex).
    pub commit_id: String,
    /// Target Merkle tree digest.
    pub tree: Digest,
    /// Normalized guest destination directory.
    pub guest_path: String,
    /// `true` when computed as an incremental content-hash delta against the sandbox's prior sync.
    pub incremental: bool,
    /// `.tar.gz` bytes containing either the full tree or only changed/added entries.
    pub archive_tar_gz: Vec<u8>,
    /// Validated relative paths removed since the prior sync (deepest-first).
    pub deletes: Vec<RelPath>,
    /// Number of entries written by `archive_tar_gz`.
    pub written_entries: u64,
    /// Number of unchanged entries skipped by incremental delta sync.
    pub unchanged_entries: u64,
    /// Preserved host repo path metadata if attached during creation.
    pub host_repo_path: String,
    /// Preserved base commit digest metadata if attached during creation.
    pub base_commit: String,
}

#[derive(Debug, Clone)]
struct SyncedSandboxWorkspace {
    branch: String,
    mount_path: String,
    base_commit: String,
    head_commit: String,
    tree: Digest,
    host_repo_path: String,
}

impl SyncedSandboxWorkspace {
    fn to_proto(&self) -> SandboxWorkspaceInfo {
        SandboxWorkspaceInfo {
            branch: self.branch.clone(),
            mount_path: self.mount_path.clone(),
            base_commit: self.base_commit.clone(),
            head_commit: self.head_commit.clone(),
            tree_id: self.tree.to_hex(),
            host_repo_path: self.host_repo_path.clone(),
        }
    }
}

/// Host-side CAS workspace manager owned by [`crate::sandbox::SandboxManager`].
#[derive(Debug)]
pub struct WorkspaceCasManager {
    store: WorkspaceStore,
    /// Tracks the last synced CAS tree per `(sandbox_id, normalized_guest_path)` so subsequent
    /// pushes compute minimal content-hash deltas instead of re-sending unchanged files.
    synced: RwLock<HashMap<(String, String), SyncedSandboxWorkspace>>,
}

impl WorkspaceCasManager {
    /// Open or initialize the host-side CAS workspace store at `root`.
    pub fn open(root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let store = WorkspaceStore::open(root)?;
        Ok(Self {
            store,
            synced: RwLock::new(HashMap::new()),
        })
    }

    /// Borrow the underlying [`WorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &WorkspaceStore {
        &self.store
    }

    /// Validate a [`WorkspaceConfig`] attached to `CreateSandbox` or `ForkSandbox`.
    ///
    /// Returns `Ok(None)` when neither `host_repo_path` nor `branch` is set.
    pub fn validate_workspace_config(
        &self,
        cfg: &WorkspaceConfig,
    ) -> Result<Option<ValidatedWorkspaceSpec>, SandboxError> {
        if cfg.host_repo_path.is_empty() && cfg.branch.is_empty() {
            return Ok(None);
        }

        let mount_path = normalize_workspace_guest_path(&cfg.mount_path)?;
        let branch = if cfg.branch.is_empty() {
            None
        } else {
            Some(BranchName::parse(&cfg.branch).map_err(map_cas_error)?)
        };

        let host_repo_path = if cfg.host_repo_path.is_empty() {
            let b = branch.as_ref().ok_or_else(|| {
                SandboxError::InvalidArgument(
                    "workspace must specify branch or host_repo_path".to_string(),
                )
            })?;
            // Fail fast before booting/forking a VM if the referenced branch does not exist.
            let _ = self.store.branch_head(b).map_err(map_cas_error)?;
            None
        } else {
            let path = PathBuf::from(&cfg.host_repo_path);
            if !path.is_dir() {
                return Err(SandboxError::InvalidArgument(format!(
                    "workspace host_repo_path `{}` does not exist or is not a directory",
                    cfg.host_repo_path
                )));
            }
            Some(path)
        };

        Ok(Some(ValidatedWorkspaceSpec {
            host_repo_path,
            branch,
            mount_path,
            git_repo: cfg.git_repo,
        }))
    }

    /// Ensure the CAS branch required by `spec` exists (snapshotting `host_repo_path` when set)
    /// and return `(branch_name, commit_hex, host_repo_path_str)`.
    pub async fn materialize_workspace_spec(
        &self,
        sandbox_id: &str,
        spec: &ValidatedWorkspaceSpec,
    ) -> Result<(String, String, String), SandboxError> {
        let branch_name = match &spec.branch {
            Some(b) => b.clone(),
            None => BranchName::parse(&format!("ws-{sandbox_id}")).map_err(map_cas_error)?,
        };
        let Some(ref host_dir) = spec.host_repo_path else {
            let store = self.store.clone();
            let b = branch_name.clone();
            let head = run_blocking(move || store.branch_head(&b).map_err(map_cas_error)).await?;
            return Ok((
                branch_name.as_str().to_string(),
                head.to_hex(),
                String::new(),
            ));
        };

        let store = self.store.clone();
        let dir = host_dir.clone();
        let b = branch_name.clone();
        let use_git = spec.git_repo || dir.join(".git").exists();
        let sb_id = sandbox_id.to_string();

        let commit_hex = run_blocking(move || {
            let mut opts = CommitOptions::new(format!("Initial workspace snapshot for {sb_id}"));
            opts.metadata.insert("sandbox_id".to_string(), sb_id);
            let res = if use_git {
                store
                    .snapshot_git_repo(&dir, &b, opts)
                    .map(|g| g.commit)
                    .map_err(map_cas_error)?
            } else {
                let ingest = IngestOptions::for_host_git_worktree();
                store
                    .commit_directory(&b, &dir, &ingest, opts)
                    .map_err(map_cas_error)?
            };
            Ok(res.commit.to_hex())
        })
        .await?;

        Ok((
            branch_name.as_str().to_string(),
            commit_hex,
            host_dir.to_string_lossy().into_owned(),
        ))
    }

    /// Snapshot a host directory or Git repository into a CAS branch.
    pub async fn snapshot_workspace(
        &self,
        req: SnapshotWorkspaceRequest,
    ) -> Result<SnapshotWorkspaceResponse, SandboxError> {
        if req.host_path.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "host_path must not be empty".to_string(),
            ));
        }
        if req.branch.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "branch must not be empty".to_string(),
            ));
        }
        let branch = BranchName::parse(&req.branch).map_err(map_cas_error)?;
        let host_path = PathBuf::from(&req.host_path);
        if !host_path.is_dir() {
            return Err(SandboxError::InvalidArgument(format!(
                "host_path `{}` does not exist or is not a directory",
                req.host_path
            )));
        }

        let store = self.store.clone();
        let message = if req.message.is_empty() {
            format!("Snapshot {}", req.host_path)
        } else {
            req.message
        };
        let author = (!req.author.is_empty()).then_some(req.author);
        let git_repo = req.git_repo;

        run_blocking(move || {
            let mut commit_opts = CommitOptions::new(message);
            commit_opts.author = author;
            if git_repo {
                let git_res = store
                    .snapshot_git_repo(&host_path, &branch, commit_opts)
                    .map_err(map_cas_error)?;
                let commit_obj = store
                    .get_commit(git_res.commit.commit)
                    .map_err(map_cas_error)?;
                Ok(SnapshotWorkspaceResponse {
                    branch: branch.as_str().to_string(),
                    commit: Some(commit_to_proto(git_res.commit.commit, &commit_obj)),
                    file_count: git_res.commit.snapshot.files,
                    total_bytes: git_res.commit.snapshot.total_bytes,
                    new_blobs: git_res.commit.snapshot.new_blobs,
                    reused_blobs: git_res.commit.snapshot.deduplicated_blobs,
                    git_head_oid: git_res.git_status.head_oid,
                    git_branch: git_res.git_status.branch.unwrap_or_default(),
                    git_is_clean: git_res.git_status.is_clean,
                })
            } else {
                let ingest = IngestOptions::for_host_git_worktree();
                let res = store
                    .commit_directory(&branch, &host_path, &ingest, commit_opts)
                    .map_err(map_cas_error)?;
                let commit_obj = store.get_commit(res.commit).map_err(map_cas_error)?;
                Ok(SnapshotWorkspaceResponse {
                    branch: branch.as_str().to_string(),
                    commit: Some(commit_to_proto(res.commit, &commit_obj)),
                    file_count: res.snapshot.files,
                    total_bytes: res.snapshot.total_bytes,
                    new_blobs: res.snapshot.new_blobs,
                    reused_blobs: res.snapshot.deduplicated_blobs,
                    git_head_oid: String::new(),
                    git_branch: String::new(),
                    git_is_clean: false,
                })
            }
        })
        .await
    }

    /// List all CAS workspace branches in deterministic order.
    pub async fn list_branches(&self) -> Result<ListWorkspaceBranchesResponse, SandboxError> {
        let store = self.store.clone();
        run_blocking(move || {
            let raw = store.list_branches().map_err(map_cas_error)?;
            let mut branches = Vec::with_capacity(raw.len());
            for item in raw {
                let commit = store.get_commit(item.head).map_err(map_cas_error)?;
                branches.push(branch_to_proto(item.name.as_str(), item.head, &commit));
            }
            Ok(ListWorkspaceBranchesResponse { branches })
        })
        .await
    }

    /// Zero-copy `O(1)` fork of an existing CAS branch.
    pub async fn fork_branch(
        &self,
        req: ForkWorkspaceBranchRequest,
    ) -> Result<ForkWorkspaceBranchResponse, SandboxError> {
        let source = BranchName::parse(&req.source_branch).map_err(map_cas_error)?;
        let target = BranchName::parse(&req.new_branch).map_err(map_cas_error)?;
        let store = self.store.clone();
        run_blocking(move || {
            let head = store.fork_branch(&source, &target).map_err(map_cas_error)?;
            let commit = store.get_commit(head).map_err(map_cas_error)?;
            Ok(ForkWorkspaceBranchResponse {
                branch: Some(branch_to_proto(target.as_str(), head, &commit)),
            })
        })
        .await
    }

    /// Delete a CAS workspace branch reference.
    pub async fn delete_branch(
        &self,
        req: DeleteWorkspaceBranchRequest,
    ) -> Result<DeleteWorkspaceBranchResponse, SandboxError> {
        let branch = BranchName::parse(&req.branch).map_err(map_cas_error)?;
        let store = self.store.clone();
        run_blocking(move || {
            store.delete_branch(&branch).map_err(map_cas_error)?;
            Ok(DeleteWorkspaceBranchResponse {
                branch: branch.as_str().to_string(),
            })
        })
        .await
    }

    /// Compute structured diff and optional unified patch between `base_ref` and `target_ref`.
    pub async fn diff_workspace(
        &self,
        req: DiffWorkspaceRequest,
    ) -> Result<DiffWorkspaceResponse, SandboxError> {
        if req.base_ref.is_empty() || req.target_ref.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "base_ref and target_ref must not be empty".to_string(),
            ));
        }
        let store = self.store.clone();
        run_blocking(move || {
            let (_, base_tree) = resolve_ref_to_tree(&store, &req.base_ref)?;
            let (_, target_tree) = resolve_ref_to_tree(&store, &req.target_ref)?;
            let diff = store
                .diff_trees(base_tree, target_tree)
                .map_err(map_cas_error)?;
            let unified_patch = if req.include_patch {
                let mut opts = UnifiedDiffOptions::default();
                if req.context_lines > 0 {
                    opts.context_lines = req.context_lines as usize;
                }
                store
                    .render_unified_diff(&diff, &opts)
                    .map_err(map_cas_error)?
            } else {
                String::new()
            };

            let entries = diff.entries.iter().map(diff_entry_to_proto).collect();
            let stats = tree_diff_stats_to_proto(&diff);
            Ok(DiffWorkspaceResponse {
                base_tree: base_tree.to_hex(),
                target_tree: target_tree.to_hex(),
                entries,
                stats: Some(stats),
                unified_patch,
            })
        })
        .await
    }

    /// Prepare a full or incremental `.tar.gz` bundle (plus any deleted paths) for pushing `branch`
    /// into `sandbox_id` at `guest_path`.
    pub async fn prepare_push_to_sandbox(
        &self,
        sandbox_id: &str,
        branch_raw: &str,
        guest_path_raw: &str,
        full_sync: bool,
        override_host_repo: Option<&str>,
    ) -> Result<PreparedWorkspacePush, SandboxError> {
        let branch = BranchName::parse(branch_raw).map_err(map_cas_error)?;
        let guest_path = normalize_workspace_guest_path(guest_path_raw)?;

        let prev = self
            .synced
            .read()
            .map_err(|_| SandboxError::Internal("workspace sync lock poisoned".to_string()))?
            .get(&(sandbox_id.to_string(), guest_path.clone()))
            .cloned();

        let prev_tree = if full_sync {
            None
        } else {
            prev.as_ref().map(|s| s.tree)
        };
        let host_repo_path = override_host_repo
            .map(ToOwned::to_owned)
            .or_else(|| prev.as_ref().map(|s| s.host_repo_path.clone()))
            .unwrap_or_default();
        let prev_base_commit = prev.as_ref().map(|s| s.base_commit.clone());

        let store = self.store.clone();
        run_blocking(move || {
            let commit_id = store.branch_head(&branch).map_err(map_cas_error)?;
            let commit = store.get_commit(commit_id).map_err(map_cas_error)?;
            let target_tree = commit.tree;
            let commit_hex = commit_id.to_hex();
            let base_commit = prev_base_commit.unwrap_or_else(|| commit_hex.clone());

            if let Some(base_tree) = prev_tree {
                let plan = store
                    .plan_delta(base_tree, target_tree)
                    .map_err(map_cas_error)?;
                let written_entries = plan.writes.len() as u64;
                let bundle = store
                    .export_delta_bundle(base_tree, target_tree, Compression::Gzip)
                    .map_err(map_cas_error)?;
                Ok(PreparedWorkspacePush {
                    branch: branch.as_str().to_string(),
                    commit_id: commit_hex,
                    tree: target_tree,
                    guest_path,
                    incremental: true,
                    archive_tar_gz: bundle.archive,
                    deletes: bundle.deletes,
                    written_entries,
                    unchanged_entries: bundle.unchanged_entries,
                    host_repo_path,
                    base_commit,
                })
            } else {
                let manifest = store.build_manifest(target_tree).map_err(map_cas_error)?;
                let written_entries = manifest.entries.len() as u64;
                let archive_tar_gz = store
                    .export_tree_tar(target_tree, Compression::Gzip)
                    .map_err(map_cas_error)?;
                Ok(PreparedWorkspacePush {
                    branch: branch.as_str().to_string(),
                    commit_id: commit_hex,
                    tree: target_tree,
                    guest_path,
                    incremental: false,
                    archive_tar_gz,
                    deletes: Vec::new(),
                    written_entries,
                    unchanged_entries: 0,
                    host_repo_path,
                    base_commit,
                })
            }
        })
        .await
    }

    /// Record that `sandbox_id` now holds the tree described by `push`.
    pub fn record_push_complete(
        &self,
        sandbox_id: &str,
        push: &PreparedWorkspacePush,
    ) -> Result<SandboxWorkspaceInfo, SandboxError> {
        let state = SyncedSandboxWorkspace {
            branch: push.branch.clone(),
            mount_path: push.guest_path.clone(),
            base_commit: push.base_commit.clone(),
            head_commit: push.commit_id.clone(),
            tree: push.tree,
            host_repo_path: push.host_repo_path.clone(),
        };
        let info = state.to_proto();
        self.synced
            .write()
            .map_err(|_| SandboxError::Internal("workspace sync lock poisoned".to_string()))?
            .insert((sandbox_id.to_string(), push.guest_path.clone()), state);
        Ok(info)
    }

    /// Ingest a validated `.tar.gz` pulled from a sandbox into `branch` and update the sandbox's
    /// synced tree state.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_pulled_tar(
        &self,
        sandbox_id: &str,
        branch_raw: &str,
        guest_path_raw: &str,
        tar_gz_bytes: Vec<u8>,
        message: String,
        author: String,
    ) -> Result<(SyncWorkspaceFromSandboxResponse, SandboxWorkspaceInfo), SandboxError> {
        let branch = BranchName::parse(branch_raw).map_err(map_cas_error)?;
        let guest_path = normalize_workspace_guest_path(guest_path_raw)?;
        let sb_id = sandbox_id.to_string();
        let store = self.store.clone();

        let (resp, new_tree, commit_hex, parent_hex) = run_blocking(move || {
            let prev_head = match store.branch_head(&branch) {
                Ok(h) => Some(h),
                Err(CasError::BranchNotFound(_)) => None,
                Err(err) => return Err(map_cas_error(err)),
            };
            let prev_tree = match prev_head {
                Some(h) => Some(store.get_commit(h).map_err(map_cas_error)?.tree),
                None => None,
            };

            let mut commit_opts = CommitOptions::new(if message.is_empty() {
                format!("Sync workspace from sandbox {sb_id}")
            } else {
                message
            });
            if !author.is_empty() {
                commit_opts.author = Some(author);
            }
            commit_opts.metadata.insert("sandbox_id".to_string(), sb_id);

            // Invariant I7: untrusted guest tar streams always use strict `GitDirPolicy::Protect`
            // and bounded `CasLimits::default()`.
            let ingest = IngestOptions::default();
            let res = store
                .commit_tar(
                    &branch,
                    &tar_gz_bytes,
                    Compression::Gzip,
                    &ingest,
                    commit_opts,
                )
                .map_err(map_cas_error)?;
            let commit_obj = store.get_commit(res.commit).map_err(map_cas_error)?;

            let diff_stats = if let Some(pt) = prev_tree {
                let d = store
                    .diff_trees(pt, res.snapshot.tree)
                    .map_err(map_cas_error)?;
                Some(tree_diff_stats_to_proto(&d))
            } else {
                Some(WorkspaceDiffStats {
                    added: res.snapshot.files + res.snapshot.dirs + res.snapshot.symlinks,
                    deleted: 0,
                    modified: 0,
                    bytes_added: res.snapshot.total_bytes,
                    bytes_deleted: 0,
                })
            };

            let commit_hex = res.commit.to_hex();
            let parent_hex = prev_head.map(|d| d.to_hex()).unwrap_or_default();
            let resp = SyncWorkspaceFromSandboxResponse {
                branch: branch.as_str().to_string(),
                commit: Some(commit_to_proto(res.commit, &commit_obj)),
                parent_commit_id: parent_hex.clone(),
                file_count: res.snapshot.files,
                total_bytes: res.snapshot.total_bytes,
                new_blobs: res.snapshot.new_blobs,
                reused_blobs: res.snapshot.deduplicated_blobs,
                diff_from_parent: diff_stats,
            };
            Ok((resp, res.snapshot.tree, commit_hex, parent_hex))
        })
        .await?;

        let mut guard = self
            .synced
            .write()
            .map_err(|_| SandboxError::Internal("workspace sync lock poisoned".to_string()))?;
        let key = (sandbox_id.to_string(), guest_path.clone());
        let (base_commit, host_repo_path) = match guard.get(&key) {
            Some(prev) => (prev.base_commit.clone(), prev.host_repo_path.clone()),
            None => (
                if parent_hex.is_empty() {
                    commit_hex.clone()
                } else {
                    parent_hex
                },
                String::new(),
            ),
        };
        let state = SyncedSandboxWorkspace {
            branch: branch_raw.to_string(),
            mount_path: guest_path,
            base_commit,
            head_commit: commit_hex,
            tree: new_tree,
            host_repo_path,
        };
        let info = state.to_proto();
        guard.insert(key, state);
        Ok((resp, info))
    }

    /// Perform a drift-checked merge-back (or dry-run review) into a host directory or Git repo.
    pub async fn merge_back(
        &self,
        req: MergeBackWorkspaceRequest,
    ) -> Result<MergeBackWorkspaceResponse, SandboxError> {
        if req.target_ref.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "target_ref must not be empty".to_string(),
            ));
        }
        if req.host_dir.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "host_dir must not be empty".to_string(),
            ));
        }
        let host_dir = PathBuf::from(&req.host_dir);
        if !host_dir.is_dir() {
            return Err(SandboxError::InvalidArgument(format!(
                "host_dir `{}` does not exist or is not a directory",
                req.host_dir
            )));
        }

        let drift_policy = match WorkspaceDriftPolicy::try_from(req.drift_policy)
            .unwrap_or(WorkspaceDriftPolicy::Unspecified)
        {
            WorkspaceDriftPolicy::Unspecified | WorkspaceDriftPolicy::FailOnConflict => {
                DriftPolicy::FailOnConflict
            }
            WorkspaceDriftPolicy::FailOnAnyDrift => DriftPolicy::FailOnAnyDrift,
            WorkspaceDriftPolicy::ForceOverwrite => DriftPolicy::Overwrite,
        };

        let git_mode = match WorkspaceGitMergeMode::try_from(req.git_mode)
            .unwrap_or(WorkspaceGitMergeMode::Unspecified)
        {
            WorkspaceGitMergeMode::Unspecified | WorkspaceGitMergeMode::None => {
                WorkspaceGitMergeMode::None
            }
            WorkspaceGitMergeMode::WorkingTree => WorkspaceGitMergeMode::WorkingTree,
            WorkspaceGitMergeMode::NewBranch => WorkspaceGitMergeMode::NewBranch,
        };

        let store = self.store.clone();
        run_blocking(move || {
            let (target_commit_opt, target_tree) = resolve_ref_to_tree(&store, &req.target_ref)?;
            let base_tree = if !req.base_ref.is_empty() {
                resolve_ref_to_tree(&store, &req.base_ref)?.1
            } else if let Some(cid) = target_commit_opt {
                let commit = store.get_commit(cid).map_err(map_cas_error)?;
                let parent_id = commit.parents.first().copied().ok_or_else(|| {
                    SandboxError::InvalidArgument(format!(
                        "base_ref is empty and target_ref `{}` has no parent commit",
                        req.target_ref
                    ))
                })?;
                store.get_commit(parent_id).map_err(map_cas_error)?.tree
            } else {
                return Err(SandboxError::InvalidArgument(
                    "base_ref is required when target_ref is a raw tree digest".to_string(),
                ));
            };

            let opts = MergeBackOptions {
                drift_policy,
                git_dir_policy: GitDirPolicy::Protect,
                ..MergeBackOptions::default()
            };

            match git_mode {
                WorkspaceGitMergeMode::None | WorkspaceGitMergeMode::Unspecified => {
                    if req.dry_run {
                        let plan = store
                            .plan_merge_back(base_tree, target_tree, &host_dir, &opts)
                            .map_err(map_cas_error)?;
                        Ok(MergeBackWorkspaceResponse {
                            applied: false,
                            dry_run: true,
                            base_tree: base_tree.to_hex(),
                            target_tree: target_tree.to_hex(),
                            stats: Some(tree_diff_stats_to_proto(&plan.diff)),
                            unified_patch: plan.patch,
                            conflicting_drift: plan
                                .drift_conflicts
                                .iter()
                                .map(drift_to_proto)
                                .collect(),
                            non_conflicting_drift: plan
                                .non_conflicting_drift
                                .iter()
                                .map(drift_to_proto)
                                .collect(),
                            git_branch: String::new(),
                            git_commit_oid: String::new(),
                        })
                    } else {
                        let res = store
                            .merge_back_to_directory(base_tree, target_tree, &host_dir, &opts)
                            .map_err(map_cas_error)?;
                        Ok(MergeBackWorkspaceResponse {
                            applied: !res.plan.diff.is_empty(),
                            dry_run: false,
                            base_tree: base_tree.to_hex(),
                            target_tree: target_tree.to_hex(),
                            stats: Some(tree_diff_stats_to_proto(&res.plan.diff)),
                            unified_patch: res.plan.patch,
                            conflicting_drift: res
                                .plan
                                .drift_conflicts
                                .iter()
                                .map(drift_to_proto)
                                .collect(),
                            non_conflicting_drift: res
                                .plan
                                .non_conflicting_drift
                                .iter()
                                .map(drift_to_proto)
                                .collect(),
                            git_branch: String::new(),
                            git_commit_oid: String::new(),
                        })
                    }
                }
                WorkspaceGitMergeMode::WorkingTree => {
                    let allow_dirty = if req.git_allow_dirty {
                        AllowDirtyWorktree::YesIfNoConflict
                    } else {
                        AllowDirtyWorktree::No
                    };
                    if req.dry_run {
                        let status = inspect_git_repo(&host_dir).map_err(map_cas_error)?;
                        let plan = store
                            .plan_merge_back(base_tree, target_tree, &status.repo_root, &opts)
                            .map_err(map_cas_error)?;
                        Ok(MergeBackWorkspaceResponse {
                            applied: false,
                            dry_run: true,
                            base_tree: base_tree.to_hex(),
                            target_tree: target_tree.to_hex(),
                            stats: Some(tree_diff_stats_to_proto(&plan.diff)),
                            unified_patch: plan.patch,
                            conflicting_drift: plan
                                .drift_conflicts
                                .iter()
                                .map(drift_to_proto)
                                .collect(),
                            non_conflicting_drift: plan
                                .non_conflicting_drift
                                .iter()
                                .map(drift_to_proto)
                                .collect(),
                            git_branch: status.branch.unwrap_or_default(),
                            git_commit_oid: String::new(),
                        })
                    } else {
                        let res = store
                            .merge_back_to_git(
                                base_tree,
                                target_tree,
                                &host_dir,
                                GitMergeMode::WorkingTree { allow_dirty },
                                &opts,
                            )
                            .map_err(map_cas_error)?;
                        Ok(MergeBackWorkspaceResponse {
                            applied: res.applied,
                            dry_run: false,
                            base_tree: base_tree.to_hex(),
                            target_tree: target_tree.to_hex(),
                            stats: Some(tree_diff_stats_to_proto(&res.diff)),
                            unified_patch: res.patch,
                            conflicting_drift: Vec::new(),
                            non_conflicting_drift: Vec::new(),
                            git_branch: res.branch.unwrap_or_default(),
                            git_commit_oid: res.commit_oid.unwrap_or_default(),
                        })
                    }
                }
                WorkspaceGitMergeMode::NewBranch => {
                    let branch_name = BranchName::parse(&req.git_branch).map_err(map_cas_error)?;
                    if req.dry_run {
                        let _status = inspect_git_repo(&host_dir).map_err(map_cas_error)?;
                        let diff = store
                            .diff_trees(base_tree, target_tree)
                            .map_err(map_cas_error)?;
                        let patch = store
                            .render_unified_diff(&diff, &opts.diff_options)
                            .map_err(map_cas_error)?;
                        Ok(MergeBackWorkspaceResponse {
                            applied: false,
                            dry_run: true,
                            base_tree: base_tree.to_hex(),
                            target_tree: target_tree.to_hex(),
                            stats: Some(tree_diff_stats_to_proto(&diff)),
                            unified_patch: patch,
                            conflicting_drift: Vec::new(),
                            non_conflicting_drift: Vec::new(),
                            git_branch: branch_name.as_str().to_string(),
                            git_commit_oid: String::new(),
                        })
                    } else {
                        let commit_message = if req.commit_message.is_empty() {
                            format!("pumice: merge workspace {}", req.target_ref)
                        } else {
                            req.commit_message
                        };
                        let author_name = if req.author_name.is_empty() {
                            "Pumice Agent".to_string()
                        } else {
                            req.author_name
                        };
                        let author_email = if req.author_email.is_empty() {
                            "pumice@localhost".to_string()
                        } else {
                            req.author_email
                        };
                        let base_rev = (!req.git_base_rev.is_empty()).then_some(req.git_base_rev);
                        let res = store
                            .merge_back_to_git(
                                base_tree,
                                target_tree,
                                &host_dir,
                                GitMergeMode::NewBranchCommit {
                                    branch_name,
                                    base_rev,
                                    commit_message,
                                    author_name,
                                    author_email,
                                },
                                &opts,
                            )
                            .map_err(map_cas_error)?;
                        Ok(MergeBackWorkspaceResponse {
                            applied: res.applied,
                            dry_run: false,
                            base_tree: base_tree.to_hex(),
                            target_tree: target_tree.to_hex(),
                            stats: Some(tree_diff_stats_to_proto(&res.diff)),
                            unified_patch: res.patch,
                            conflicting_drift: Vec::new(),
                            non_conflicting_drift: Vec::new(),
                            git_branch: res.branch.unwrap_or_default(),
                            git_commit_oid: res.commit_oid.unwrap_or_default(),
                        })
                    }
                }
            }
        })
        .await
    }

    /// Clear all per-sandbox sync tracking records for `sandbox_id`.
    pub fn remove_sandbox(&self, sandbox_id: &str) {
        if let Ok(mut guard) = self.synced.write() {
            guard.retain(|(sb, _), _| sb != sandbox_id);
        }
    }

    /// Return the most recently synced workspace metadata for `sandbox_id`, if any.
    #[must_use]
    pub fn get_sandbox_info(&self, sandbox_id: &str) -> Option<SandboxWorkspaceInfo> {
        let guard = self.synced.read().ok()?;
        guard
            .iter()
            .find(|((sb, _), _)| sb == sandbox_id)
            .map(|(_, state)| state.to_proto())
    }
}

impl SandboxManager {
    /// Incrementally push a CAS workspace branch into a `Ready` sandbox over `VirtioConsole`
    /// tar streaming (zero FUSE in guest hot path per ADR-0003).
    pub async fn sync_workspace_to_sandbox(
        self: &Arc<Self>,
        sandbox_id: &str,
        branch: &str,
        guest_path: &str,
        full_sync: bool,
        override_host_repo: Option<&str>,
    ) -> Result<SyncWorkspaceToSandboxResponse, SandboxError> {
        let _ = self.require_ready_console(sandbox_id)?;
        let push = self
            .workspaces
            .prepare_push_to_sandbox(
                sandbox_id,
                branch,
                guest_path,
                full_sync,
                override_host_repo,
            )
            .await?;

        if !push.deletes.is_empty() {
            let mut argv = Vec::with_capacity(push.deletes.len() + 3);
            argv.push("/bin/rm".to_string());
            argv.push("-rf".to_string());
            argv.push("--".to_string());
            for rel in &push.deletes {
                argv.push(format!("{}/{}", push.guest_path, rel.as_str()));
            }
            let mut rx = self
                .run_command(RunCommandParams {
                    sandbox_id: sandbox_id.to_string(),
                    argv,
                    env: HashMap::new(),
                    cwd: String::new(),
                    timeout_ms: 30_000,
                })
                .await?;
            while let Some(item) = rx.recv().await {
                let ev = item.map_err(|s| {
                    SandboxError::Internal(format!(
                        "workspace incremental delete failed inside sandbox `{sandbox_id}`: {}",
                        s.message()
                    ))
                })?;
                if let Some(run_command_event::Event::Exit(exit)) = ev.event
                    && exit.exit_code != 0
                {
                    return Err(SandboxError::Internal(format!(
                        "workspace incremental delete exited with status {} ({})",
                        exit.exit_code, exit.error_message
                    )));
                }
            }
        }

        let mut bytes_transferred = 0u64;
        if push.written_entries > 0 || !push.incremental {
            let total_bytes = push.archive_tar_gz.len() as u64;
            let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
            let archive_bytes = push.archive_tar_gz.clone();
            let pump = tokio::spawn(async move {
                for chunk in archive_bytes.chunks(COPY_CHUNK_SIZE) {
                    if tx.send(chunk.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            let done = self
                .copy_to_sandbox(
                    sandbox_id,
                    push.guest_path.clone(),
                    WireCopyFormat::TarGz,
                    0o755,
                    total_bytes,
                    rx,
                )
                .await?;
            let _ = pump.await;
            bytes_transferred = if done.bytes_transferred > 0 {
                done.bytes_transferred
            } else {
                total_bytes
            };
        }

        let ws_info = self.workspaces.record_push_complete(sandbox_id, &push)?;
        let _ = self.set_workspace_info(sandbox_id, ws_info)?;

        Ok(SyncWorkspaceToSandboxResponse {
            branch: push.branch,
            commit_id: push.commit_id,
            tree_id: push.tree.to_hex(),
            guest_path: push.guest_path,
            incremental: push.incremental,
            written_entries: push.written_entries,
            deleted_entries: push.deletes.len() as u64,
            unchanged_entries: push.unchanged_entries,
            bytes_transferred,
        })
    }

    /// Pull a workspace directory from a `Ready` sandbox, validate against Invariant I7, and
    /// commit it into a host-side CAS workspace branch.
    pub async fn sync_workspace_from_sandbox(
        &self,
        sandbox_id: &str,
        branch: &str,
        guest_path: &str,
        message: String,
        author: String,
    ) -> Result<SyncWorkspaceFromSandboxResponse, SandboxError> {
        let _ = BranchName::parse(branch).map_err(map_cas_error)?;
        let normalized_guest_path = normalize_workspace_guest_path(guest_path)?;
        let outcome = self
            .copy_from_sandbox(
                sandbox_id,
                normalized_guest_path.clone(),
                ProtoCopyFormat::TarGz,
                ExtractLimits::default(),
            )
            .await?;

        let (resp, ws_info) = self
            .workspaces
            .commit_pulled_tar(
                sandbox_id,
                branch,
                &normalized_guest_path,
                outcome.bytes,
                message,
                author,
            )
            .await?;
        let _ = self.set_workspace_info(sandbox_id, ws_info)?;
        Ok(resp)
    }
}

/// Validate and normalize a workspace guest destination path (rejecting `/` and traversal).
pub fn normalize_workspace_guest_path(raw: &str) -> Result<String, SandboxError> {
    let candidate = if raw.is_empty() {
        DEFAULT_WORKSPACE_GUEST_PATH
    } else {
        raw
    };
    validate_guest_path(candidate).map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
    let trimmed = candidate.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidArgument(
            "workspace guest_path must not be root '/'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

async fn run_blocking<F, T>(f: F) -> Result<T, SandboxError>
where
    F: FnOnce() -> Result<T, SandboxError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| SandboxError::Internal(format!("workspace CAS worker failed: {err}")))?
}

fn resolve_ref_to_tree(
    store: &WorkspaceStore,
    raw_ref: &str,
) -> Result<(Option<Digest>, Digest), SandboxError> {
    if let Ok(branch) = BranchName::parse(raw_ref) {
        match store.branch_head(&branch) {
            Ok(cid) => {
                let commit = store.get_commit(cid).map_err(map_cas_error)?;
                return Ok((Some(cid), commit.tree));
            }
            Err(CasError::BranchNotFound(_)) if raw_ref.len() == 64 => {}
            Err(err) => return Err(map_cas_error(err)),
        }
    }

    if raw_ref.len() == 64
        && let Ok(digest) = Digest::from_hex(raw_ref)
    {
        if let Ok(commit) = store.get_commit(digest) {
            return Ok((Some(digest), commit.tree));
        }
        if store.objects().get_tree(digest).is_ok() {
            return Ok((None, digest));
        }
        return Err(SandboxError::NotFound(format!(
            "workspace commit or tree `{raw_ref}` not found"
        )));
    }

    Err(SandboxError::NotFound(format!(
        "workspace ref `{raw_ref}` not found"
    )))
}

fn commit_to_proto(commit_id: Digest, commit: &Commit) -> WorkspaceCommitInfo {
    WorkspaceCommitInfo {
        commit_id: commit_id.to_hex(),
        tree_id: commit.tree.to_hex(),
        parents: commit.parents.iter().map(Digest::to_hex).collect(),
        message: commit.message.clone(),
        author: commit.author.clone().unwrap_or_default(),
        created_at_unix_ms: commit.created_at_unix_ms,
        metadata: commit
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

fn branch_to_proto(name: &str, head: Digest, commit: &Commit) -> WorkspaceBranchInfo {
    WorkspaceBranchInfo {
        name: name.to_string(),
        head_commit_id: head.to_hex(),
        tree_id: commit.tree.to_hex(),
        message: commit.message.clone(),
        created_at_unix_ms: commit.created_at_unix_ms,
        metadata: commit
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

fn flat_entry_kind_and_size(entry: &FlatEntry) -> (&'static str, u64) {
    match entry {
        FlatEntry::File { size, .. } => ("file", *size),
        FlatEntry::Symlink { .. } => ("symlink", 0),
        FlatEntry::Dir { .. } => ("dir", 0),
    }
}

fn diff_entry_to_proto(entry: &DiffEntry) -> WorkspaceDiffEntry {
    match entry {
        DiffEntry::Added { path, entry } => {
            let (kind, size) = flat_entry_kind_and_size(entry);
            WorkspaceDiffEntry {
                path: path.as_str().to_string(),
                kind: WorkspaceDiffKind::Added as i32,
                old_kind: String::new(),
                new_kind: kind.to_string(),
                old_size: 0,
                new_size: size,
            }
        }
        DiffEntry::Deleted { path, previous } => {
            let (kind, size) = flat_entry_kind_and_size(previous);
            WorkspaceDiffEntry {
                path: path.as_str().to_string(),
                kind: WorkspaceDiffKind::Deleted as i32,
                old_kind: kind.to_string(),
                new_kind: String::new(),
                old_size: size,
                new_size: 0,
            }
        }
        DiffEntry::Modified {
            path,
            previous,
            current,
        }
        | DiffEntry::TypeChanged {
            path,
            previous,
            current,
        } => {
            let (old_kind, old_size) = flat_entry_kind_and_size(previous);
            let (new_kind, new_size) = flat_entry_kind_and_size(current);
            WorkspaceDiffEntry {
                path: path.as_str().to_string(),
                kind: WorkspaceDiffKind::Modified as i32,
                old_kind: old_kind.to_string(),
                new_kind: new_kind.to_string(),
                old_size,
                new_size,
            }
        }
    }
}

fn tree_diff_stats_to_proto(diff: &TreeDiff) -> WorkspaceDiffStats {
    let mut bytes_added = 0u64;
    let mut bytes_deleted = 0u64;
    for entry in &diff.entries {
        match entry {
            DiffEntry::Added { entry, .. } => {
                bytes_added = bytes_added.saturating_add(flat_entry_kind_and_size(entry).1);
            }
            DiffEntry::Deleted { previous, .. } => {
                bytes_deleted = bytes_deleted.saturating_add(flat_entry_kind_and_size(previous).1);
            }
            DiffEntry::Modified {
                previous, current, ..
            }
            | DiffEntry::TypeChanged {
                previous, current, ..
            } => {
                bytes_deleted = bytes_deleted.saturating_add(flat_entry_kind_and_size(previous).1);
                bytes_added = bytes_added.saturating_add(flat_entry_kind_and_size(current).1);
            }
        }
    }
    WorkspaceDiffStats {
        added: diff.stats.added,
        deleted: diff.stats.deleted,
        modified: diff.stats.modified + diff.stats.type_changed,
        bytes_added,
        bytes_deleted,
    }
}

fn drift_to_proto(conflict: &HostDriftConflict) -> WorkspaceDriftEntry {
    let reason = match conflict.reason {
        DriftReason::ModifiedOnHost => "modified_on_host",
        DriftReason::DeletedOnHost => "deleted_on_host",
        DriftReason::AddedOnHost => "added_on_host",
        DriftReason::TypeChangedOnHost => "type_changed_on_host",
        _ => "host_drift",
    };
    WorkspaceDriftEntry {
        path: conflict.path.as_str().to_string(),
        reason: reason.to_string(),
    }
}

/// Map a [`CasError`] to the corresponding gRPC-friendly [`SandboxError`].
#[must_use]
pub fn map_cas_error(err: CasError) -> SandboxError {
    match err {
        CasError::InvalidDigest(_)
        | CasError::InvalidPath(_)
        | CasError::InvalidBranchName(_)
        | CasError::UnsafePath(_)
        | CasError::UnsupportedEntryType { .. }
        | CasError::ProtectedPath(_) => SandboxError::InvalidArgument(err.to_string()),
        CasError::LimitExceeded(_) => SandboxError::ResourceExhausted(err.to_string()),
        CasError::BranchNotFound(_) | CasError::ObjectNotFound { .. } => {
            SandboxError::NotFound(err.to_string())
        }
        CasError::BranchExists(_)
        | CasError::DestinationNotEmpty(_)
        | CasError::HostDrift { .. }
        | CasError::DeltaTargetMismatch { .. }
        | CasError::Git { .. } => SandboxError::FailedPrecondition(err.to_string()),
        CasError::CorruptObject { .. } | CasError::Serialization(_) | CasError::Io { .. } => {
            SandboxError::Internal(err.to_string())
        }
        other => SandboxError::Internal(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn snapshot_fork_diff_delta_and_drift_checked_merge_back_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let store_dir = tmp.path().join("cas");
        let host_dir = tmp.path().join("repo");
        fs::create_dir_all(&host_dir).unwrap();
        fs::write(host_dir.join("hello.txt"), "hello v1\n").unwrap();
        fs::write(host_dir.join("keep.txt"), "unchanged\n").unwrap();

        let mgr = WorkspaceCasManager::open(&store_dir).unwrap();

        // 1. Snapshot host directory into branch `main`.
        let snap = mgr
            .snapshot_workspace(SnapshotWorkspaceRequest {
                host_path: host_dir.to_string_lossy().into_owned(),
                branch: "main".to_string(),
                message: "initial".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(snap.branch, "main");
        assert_eq!(snap.file_count, 2);

        // 2. Zero-copy fork `main` -> `agent/edit-1`.
        let forked = mgr
            .fork_branch(ForkWorkspaceBranchRequest {
                source_branch: "main".to_string(),
                new_branch: "agent/edit-1".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(forked.branch.unwrap().name, "agent/edit-1");

        // 3. Initial push to sandbox is full sync.
        let push1 = mgr
            .prepare_push_to_sandbox("sb-1", "agent/edit-1", "/workspace", false, None)
            .await
            .unwrap();
        assert!(!push1.incremental);
        assert_eq!(push1.written_entries, 2);
        mgr.record_push_complete("sb-1", &push1).unwrap();

        // 4. Simulate sandbox editing `hello.txt` and adding `new.txt` -> pull tar back into CAS.
        let mut tar_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);
            for (name, data) in [
                ("hello.txt", b"hello v2 from sandbox\n".as_slice()),
                ("keep.txt", b"unchanged\n".as_slice()),
                ("new.txt", b"added\n".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, data).unwrap();
            }
            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap();
        }
        let (pulled, _) = mgr
            .commit_pulled_tar(
                "sb-1",
                "agent/edit-1",
                "/workspace",
                tar_buf,
                "agent edits".to_string(),
                String::new(),
            )
            .await
            .unwrap();
        assert_eq!(pulled.file_count, 3);
        let diff_stats = pulled.diff_from_parent.unwrap();
        assert_eq!(diff_stats.added, 1);
        assert_eq!(diff_stats.modified, 1);

        // 5. Diff with unified patch between `main` and `agent/edit-1`.
        let diff = mgr
            .diff_workspace(DiffWorkspaceRequest {
                base_ref: "main".to_string(),
                target_ref: "agent/edit-1".to_string(),
                include_patch: true,
                context_lines: 3,
            })
            .await
            .unwrap();
        assert!(diff.unified_patch.contains("-hello v1"));
        assert!(diff.unified_patch.contains("+hello v2 from sandbox"));

        // 6. Push `main` back to `sb-1` -> MUST be incremental delta with delete of `new.txt`!
        let push2 = mgr
            .prepare_push_to_sandbox("sb-1", "main", "/workspace", false, None)
            .await
            .unwrap();
        assert!(push2.incremental);
        assert_eq!(push2.unchanged_entries, 1); // keep.txt skipped!
        assert_eq!(push2.deletes.len(), 1);
        assert_eq!(push2.deletes[0].as_str(), "new.txt");

        // 7. Introduce conflicting host drift on `hello.txt` -> dry-run reports conflict and
        //    merge-back refuses under default FailOnConflict.
        fs::write(host_dir.join("hello.txt"), "host conflicting edit\n").unwrap();
        let dry = mgr
            .merge_back(MergeBackWorkspaceRequest {
                base_ref: "main".to_string(),
                target_ref: "agent/edit-1".to_string(),
                host_dir: host_dir.to_string_lossy().into_owned(),
                dry_run: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(dry.dry_run);
        assert!(!dry.applied);
        assert_eq!(dry.conflicting_drift.len(), 1);
        assert_eq!(dry.conflicting_drift[0].path, "hello.txt");

        let blocked = mgr
            .merge_back(MergeBackWorkspaceRequest {
                base_ref: "main".to_string(),
                target_ref: "agent/edit-1".to_string(),
                host_dir: host_dir.to_string_lossy().into_owned(),
                dry_run: false,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(blocked, SandboxError::FailedPrecondition(_)));

        // 8. Revert host conflict and add non-overlapping host edit -> merge-back succeeds cleanly
        //    while preserving the non-overlapping host file!
        fs::write(host_dir.join("hello.txt"), "hello v1\n").unwrap();
        fs::write(host_dir.join("host_note.txt"), "keep me\n").unwrap();
        let merged = mgr
            .merge_back(MergeBackWorkspaceRequest {
                base_ref: "main".to_string(),
                target_ref: "agent/edit-1".to_string(),
                host_dir: host_dir.to_string_lossy().into_owned(),
                dry_run: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(merged.applied);
        assert_eq!(
            fs::read_to_string(host_dir.join("hello.txt")).unwrap(),
            "hello v2 from sandbox\n"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("new.txt")).unwrap(),
            "added\n"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("host_note.txt")).unwrap(),
            "keep me\n"
        );
    }

    #[test]
    fn rejects_root_or_traversal_guest_workspace_paths() {
        assert!(matches!(
            normalize_workspace_guest_path("/"),
            Err(SandboxError::InvalidArgument(_))
        ));
        assert!(matches!(
            normalize_workspace_guest_path("/workspace/../etc"),
            Err(SandboxError::InvalidArgument(_))
        ));
        assert!(matches!(
            normalize_workspace_guest_path("relative/path"),
            Err(SandboxError::InvalidArgument(_))
        ));
        assert_eq!(
            normalize_workspace_guest_path("").unwrap(),
            DEFAULT_WORKSPACE_GUEST_PATH
        );
        assert_eq!(
            normalize_workspace_guest_path("/workspace/").unwrap(),
            "/workspace"
        );
    }
}

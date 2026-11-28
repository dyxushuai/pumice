//! Endpoint request and response DTOs for the HTTP/OpenAPI gateway.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::types::{
    CheckpointInfoJson, CommandExitStatusJson, DiskCloneMethodJson, DiskInfoJson,
    NetworkConfigJson, PersistentDiskConfigJson, PtySessionInfoJson, SandboxInfoJson,
    SandboxNetworkInfoJson, SecretPlaceholderConfigJson, WorkspaceBranchInfoJson,
    WorkspaceCommitInfoJson, WorkspaceConfigJson, WorkspaceDiffEntryJson, WorkspaceDiffStatsJson,
    WorkspaceDriftEntryJson, WorkspaceDriftPolicyJson, WorkspaceGitMergeModeJson,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateSandboxRequestJson {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub vcpu_count: u32,
    #[serde(default)]
    pub mem_size_mib: u32,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub assets_dir: String,
    #[serde(default)]
    pub boot_timeout_ms: u64,
    #[serde(default)]
    pub network: Option<NetworkConfigJson>,
    #[serde(default)]
    pub workspace: Option<WorkspaceConfigJson>,
    #[serde(default)]
    pub disk: Option<PersistentDiskConfigJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxEnvelopeJson {
    pub sandbox: SandboxInfoJson,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListSandboxesResponseJson {
    pub sandboxes: Vec<SandboxInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovedResponseJson {
    pub removed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletedResponseJson {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RunCommandRequestJson {
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunCommandResponseJson {
    pub exit_code: i32,
    pub signal: i32,
    pub status: CommandExitStatusJson,
    pub stdout: String,
    pub stderr: String,
    pub stdout_b64: String,
    pub stderr_b64: String,
    pub timed_out: bool,
    pub cancelled: bool,
    pub error_message: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackResponseJson {
    pub sandbox: SandboxInfoJson,
    pub epoch_id: u64,
    pub dirty_pages_discarded: u64,
    pub rollback_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateCheckpointRequestJson {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCheckpointResponseJson {
    pub checkpoint: CheckpointInfoJson,
    pub capture_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListCheckpointsResponseJson {
    pub checkpoints: Vec<CheckpointInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ForkSandboxRequestJson {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub prewarm_hot_pages: bool,
    #[serde(default)]
    pub network: Option<NetworkConfigJson>,
    #[serde(default)]
    pub workspace: Option<WorkspaceConfigJson>,
    #[serde(default)]
    pub disk: Option<PersistentDiskConfigJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSandboxResponseJson {
    pub sandbox: SandboxInfoJson,
    pub fork_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveCheckpointResponseJson {
    pub removed: bool,
    pub removed_checkpoint_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateNetworkRequestJson {
    #[serde(deserialize_with = "Option::deserialize")]
    pub network: Option<NetworkConfigJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateNetworkResponseJson {
    pub sandbox: SandboxInfoJson,
    pub network: Option<SandboxNetworkInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReloadSecretsRequestJson {
    #[serde(default)]
    pub secrets: Vec<SecretPlaceholderConfigJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadSecretsResponseJson {
    pub sandbox: SandboxInfoJson,
    pub network: Option<SandboxNetworkInfoJson>,
    pub reloaded_secret_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListPtySessionsResponseJson {
    pub sessions: Vec<PtySessionInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosePtySessionResponseJson {
    pub sandbox_id: String,
    pub session_id: String,
    pub closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListDisksResponseJson {
    pub disks: Vec<DiskInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskEnvelopeJson {
    pub disk: DiskInfoJson,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateDiskRequestJson {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SnapshotDiskRequestJson {
    #[serde(default)]
    pub snapshot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiskResponseJson {
    pub disk: DiskInfoJson,
    pub snapshot_id: String,
    pub clone_method: DiskCloneMethodJson,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloneDiskRequestJson {
    #[serde(default)]
    pub source_snapshot_id: String,
    #[serde(default)]
    pub new_disk_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskCloneResponseJson {
    pub disk: DiskInfoJson,
    pub clone_method: DiskCloneMethodJson,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RollbackDiskRequestJson {
    #[serde(default)]
    pub snapshot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListWorkspaceBranchesResponseJson {
    pub branches: Vec<WorkspaceBranchInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SnapshotWorkspaceRequestJson {
    #[serde(default)]
    pub host_path: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub git_repo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotWorkspaceResponseJson {
    pub branch: String,
    pub commit: Option<WorkspaceCommitInfoJson>,
    pub file_count: u64,
    pub total_bytes: u64,
    pub new_blobs: u64,
    pub reused_blobs: u64,
    pub git_head_oid: String,
    pub git_branch: String,
    pub git_is_clean: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ForkWorkspaceBranchRequestJson {
    #[serde(default)]
    pub source_branch: String,
    #[serde(default)]
    pub new_branch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkWorkspaceBranchResponseJson {
    pub branch: Option<WorkspaceBranchInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiffWorkspaceRequestJson {
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub include_patch: bool,
    #[serde(default)]
    pub context_lines: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffWorkspaceResponseJson {
    pub base_tree: String,
    pub target_tree: String,
    pub entries: Vec<WorkspaceDiffEntryJson>,
    pub stats: WorkspaceDiffStatsJson,
    pub unified_patch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncWorkspaceToRequestJson {
    #[serde(default)]
    pub sandbox_id: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub guest_path: String,
    #[serde(default)]
    pub full_sync: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncWorkspaceToResponseJson {
    pub branch: String,
    pub commit_id: String,
    pub tree_id: String,
    pub guest_path: String,
    pub incremental: bool,
    pub written_entries: u64,
    pub deleted_entries: u64,
    pub unchanged_entries: u64,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncWorkspaceFromRequestJson {
    #[serde(default)]
    pub sandbox_id: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub guest_path: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub author: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncWorkspaceFromResponseJson {
    pub branch: String,
    pub commit: Option<WorkspaceCommitInfoJson>,
    pub parent_commit_id: String,
    pub file_count: u64,
    pub total_bytes: u64,
    pub new_blobs: u64,
    pub reused_blobs: u64,
    pub diff_from_parent: Option<WorkspaceDiffStatsJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MergeBackWorkspaceRequestJson {
    #[serde(default)]
    pub base_ref: String,
    #[serde(default)]
    pub target_ref: String,
    #[serde(default)]
    pub host_dir: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub drift_policy: WorkspaceDriftPolicyJson,
    #[serde(default)]
    pub git_mode: WorkspaceGitMergeModeJson,
    #[serde(default)]
    pub git_branch: String,
    #[serde(default)]
    pub git_base_rev: String,
    #[serde(default)]
    pub git_allow_dirty: bool,
    #[serde(default)]
    pub commit_message: String,
    #[serde(default)]
    pub author_name: String,
    #[serde(default)]
    pub author_email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeBackWorkspaceResponseJson {
    pub applied: bool,
    pub dry_run: bool,
    pub base_tree: String,
    pub target_tree: String,
    pub stats: WorkspaceDiffStatsJson,
    pub unified_patch: String,
    pub conflicting_drift: Vec<WorkspaceDriftEntryJson>,
    pub non_conflicting_drift: Vec<WorkspaceDriftEntryJson>,
    pub git_branch: String,
    pub git_commit_oid: String,
}

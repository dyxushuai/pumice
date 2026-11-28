export const WorkspaceDiffKind = {
  UNSPECIFIED: "UNSPECIFIED",
  ADDED: "ADDED",
  DELETED: "DELETED",
  MODIFIED: "MODIFIED",
} as const;
export type WorkspaceDiffKind = (typeof WorkspaceDiffKind)[keyof typeof WorkspaceDiffKind];

export const WorkspaceDriftPolicy = {
  UNSPECIFIED: "UNSPECIFIED",
  FAIL_ON_CONFLICT: "FAIL_ON_CONFLICT",
  FAIL_ON_ANY_DRIFT: "FAIL_ON_ANY_DRIFT",
  FORCE_OVERWRITE: "FORCE_OVERWRITE",
} as const;
export type WorkspaceDriftPolicy = (typeof WorkspaceDriftPolicy)[keyof typeof WorkspaceDriftPolicy];

export const WorkspaceGitMergeMode = {
  UNSPECIFIED: "UNSPECIFIED",
  NONE: "NONE",
  WORKING_TREE: "WORKING_TREE",
  NEW_BRANCH: "NEW_BRANCH",
} as const;
export type WorkspaceGitMergeMode =
  (typeof WorkspaceGitMergeMode)[keyof typeof WorkspaceGitMergeMode];

export interface WorkspaceCommitInfo {
  commit_id: string;
  tree_id: string;
  parents: string[];
  message: string;
  author: string;
  created_at_unix_ms: number;
  metadata: Record<string, string>;
}

export interface WorkspaceBranchInfo {
  name: string;
  head_commit_id: string;
  tree_id: string;
  message: string;
  created_at_unix_ms: number;
  metadata: Record<string, string>;
}

export interface WorkspaceDiffEntry {
  path: string;
  kind: WorkspaceDiffKind;
  old_kind: string;
  new_kind: string;
  old_size: number;
  new_size: number;
}

export interface WorkspaceDiffStats {
  added: number;
  deleted: number;
  modified: number;
  bytes_added: number;
  bytes_deleted: number;
}

export interface WorkspaceDriftEntry {
  path: string;
  reason: string;
}

export interface SnapshotWorkspaceRequest {
  host_path: string;
  branch?: string;
  message?: string;
  author?: string;
  git_repo?: boolean;
}

export interface WorkspaceSnapshotResult {
  branch: string;
  commit: WorkspaceCommitInfo | null;
  file_count: number;
  total_bytes: number;
  new_blobs: number;
  reused_blobs: number;
  git_head_oid: string;
  git_branch: string;
  git_is_clean: boolean;
}

export interface ForkWorkspaceBranchRequest {
  source_branch: string;
  new_branch: string;
}

export interface DeleteWorkspaceBranchResult {
  deleted: boolean;
}

export interface DiffWorkspaceRequest {
  base_ref: string;
  target_ref: string;
  include_patch?: boolean;
  context_lines?: number;
}

export interface WorkspaceDiffResult {
  base_tree: string;
  target_tree: string;
  entries: WorkspaceDiffEntry[];
  stats: WorkspaceDiffStats;
  unified_patch: string;
}

export interface SyncWorkspaceToSandboxRequest {
  sandbox_id: string;
  branch: string;
  guest_path?: string;
  full_sync?: boolean;
}

export interface WorkspaceSyncToResult {
  branch: string;
  commit_id: string;
  tree_id: string;
  guest_path: string;
  incremental: boolean;
  written_entries: number;
  deleted_entries: number;
  unchanged_entries: number;
  bytes_transferred: number;
}

export interface SyncWorkspaceFromSandboxRequest {
  sandbox_id: string;
  branch: string;
  guest_path?: string;
  message?: string;
  author?: string;
}

export interface WorkspaceSyncFromResult {
  branch: string;
  commit: WorkspaceCommitInfo | null;
  parent_commit_id: string;
  file_count: number;
  total_bytes: number;
  new_blobs: number;
  reused_blobs: number;
  diff_from_parent: WorkspaceDiffStats | null;
}

export interface MergeBackWorkspaceRequest {
  base_ref: string;
  target_ref: string;
  host_dir: string;
  dry_run?: boolean;
  drift_policy?: WorkspaceDriftPolicy;
  git_mode?: WorkspaceGitMergeMode;
  git_branch?: string;
  git_base_rev?: string;
  git_allow_dirty?: boolean;
  commit_message?: string;
  author_name?: string;
  author_email?: string;
}

export interface WorkspaceMergeBackResult {
  applied: boolean;
  dry_run: boolean;
  base_tree: string;
  target_tree: string;
  stats: WorkspaceDiffStats;
  unified_patch: string;
  conflicting_drift: WorkspaceDriftEntry[];
  non_conflicting_drift: WorkspaceDriftEntry[];
  git_branch: string;
  git_commit_oid: string;
}

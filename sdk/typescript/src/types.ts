export const SandboxState = {
  UNSPECIFIED: "UNSPECIFIED",
  STARTING: "STARTING",
  READY: "READY",
  RUNNING: "RUNNING",
  CHECKPOINTING: "CHECKPOINTING",
  ROLLING_BACK: "ROLLING_BACK",
  STOPPING: "STOPPING",
  STOPPED: "STOPPED",
  FAILED: "FAILED",
} as const;
export type SandboxState = (typeof SandboxState)[keyof typeof SandboxState];

export const CommandExitStatus = {
  UNSPECIFIED: "UNSPECIFIED",
  EXITED: "EXITED",
  SIGNALED: "SIGNALED",
  CANCELLED: "CANCELLED",
  TIMED_OUT: "TIMED_OUT",
  SPAWN_ERROR: "SPAWN_ERROR",
} as const;
export type CommandExitStatus = (typeof CommandExitStatus)[keyof typeof CommandExitStatus];

export const ProxyUpstreamTlsMode = {
  UNSPECIFIED: "UNSPECIFIED",
  ALL_ALLOWLISTED: "ALL_ALLOWLISTED",
  MATCHED_HOSTS: "MATCHED_HOSTS",
} as const;
export type ProxyUpstreamTlsMode = (typeof ProxyUpstreamTlsMode)[keyof typeof ProxyUpstreamTlsMode];

export const DiskCloneMethod = {
  UNSPECIFIED: "UNSPECIFIED",
  REFLINK: "REFLINK",
  SPARSE_COPY: "SPARSE_COPY",
} as const;
export type DiskCloneMethod = (typeof DiskCloneMethod)[keyof typeof DiskCloneMethod];

export const PtySessionState = {
  UNSPECIFIED: "UNSPECIFIED",
  ATTACHED: "ATTACHED",
  DETACHED: "DETACHED",
  EXITED: "EXITED",
} as const;
export type PtySessionState = (typeof PtySessionState)[keyof typeof PtySessionState];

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

export interface HealthzResponse {
  status: string;
}

export interface CapabilityFlags {
  warm_base_fork: boolean;
  in_place_rollback: boolean;
  virtio_console_shm: boolean;
  pure_ram_overlay: boolean;
  file_copy: boolean;
  mcp_server: boolean;
  user_space_network: boolean;
  interactive_pty: boolean;
  workspace_cow: boolean;
}

export interface Capabilities {
  daemon_version: string;
  wire_protocol_version: number;
  api_version: string;
  host_arch: string;
  kvm_available: boolean;
  asset_version: string;
  assets_ready: boolean;
  default_vcpu_count: number;
  default_mem_size_mib: number;
  default_command_timeout_ms: number;
  capabilities: CapabilityFlags;
}

export interface SecretPlaceholderConfig {
  name: string;
  allowed_hosts: string[];
  host_env_var?: string;
  host_file_path?: string;
  placeholder?: string;
  inject_query?: boolean;
  inject_body?: boolean;
}

export interface NetworkConfig {
  enabled?: boolean;
  allowed_hosts?: string[];
  secrets?: SecretPlaceholderConfig[];
  deny_connect?: boolean;
  upstream_tls_mode?: ProxyUpstreamTlsMode;
  upstream_tls_hosts?: string[];
  enable_mitm?: boolean;
  mitm_hosts?: string[];
  mitm_ca_guest_path?: string;
}

export interface WorkspaceConfig {
  host_repo_path?: string;
  mount_path?: string;
  read_only_anchor?: boolean;
  branch?: string;
  git_repo?: boolean;
}

export interface PersistentDiskConfig {
  disk_id: string;
  mount_path?: string;
  read_only?: boolean;
}

export interface SandboxNetworkInfo {
  enabled: boolean;
  proxy_url: string;
  allowed_hosts: string[];
  secret_names: string[];
  secret_placeholders: Record<string, string>;
  deny_connect: boolean;
  upstream_tls_mode: ProxyUpstreamTlsMode;
  mitm_enabled: boolean;
  mitm_ca_cert_pem?: string;
  mitm_ca_guest_path: string;
  mitm_hosts: string[];
}

export interface SandboxWorkspaceInfo {
  branch: string;
  mount_path: string;
  base_commit: string;
  head_commit: string;
  tree_id: string;
  host_repo_path: string;
}

export interface SandboxDiskInfo {
  disk_id: string;
  mount_path: string;
  read_only: boolean;
  device_path: string;
}

export interface SandboxInfo {
  id: string;
  name: string;
  state: SandboxState;
  parent_checkpoint_id: string;
  epoch_id: number;
  vcpu_count: number;
  mem_size_mib: number;
  created_at_unix_ms: number;
  labels: Record<string, string>;
  vmm_pid: number;
  exit_reason: string;
  serial_log_tail: string;
  rollback_count: number;
  last_rollback_us: number;
  network?: SandboxNetworkInfo | null;
  workspace?: SandboxWorkspaceInfo | null;
  disk?: SandboxDiskInfo | null;
}

export interface CreateSandboxRequest {
  name?: string;
  vcpu_count?: number;
  mem_size_mib?: number;
  env?: Record<string, string>;
  labels?: Record<string, string>;
  assets_dir?: string;
  boot_timeout_ms?: number;
  network?: NetworkConfig;
  secret_placeholders?: SecretPlaceholderConfig[];
  workspace?: WorkspaceConfig;
  disk?: PersistentDiskConfig;
}

export interface CreateSandboxResponse {
  sandbox: SandboxInfo;
  boot_us?: number;
}

export interface ListSandboxesOptions {
  include_stopped?: boolean;
  states?: SandboxState[];
  parent_checkpoint_id?: string;
  labels?: Record<string, string>;
}

export interface RemoveSandboxResponse {
  removed: boolean;
  sandbox_id?: string;
}

export interface RunCommandRequest {
  argv: string[];
  env?: Record<string, string>;
  cwd?: string;
  timeout_ms?: number;
}

export interface RunCommandResult {
  exit_code: number;
  signal: number;
  status: CommandExitStatus;
  stdout: string;
  stderr: string;
  stdout_b64: string;
  stderr_b64: string;
  timed_out: boolean;
  cancelled: boolean;
  error_message: string;
  duration_ms: number;
}

export type RunResult = RunCommandResult;

export interface RollbackResult {
  sandbox: SandboxInfo;
  epoch_id: number;
  dirty_pages_discarded: number;
  rollback_us: number;
}

export interface CheckpointInfo {
  id: string;
  name: string;
  source_sandbox_id: string;
  vcpu_count: number;
  mem_size_mib: number;
  memory_file_bytes: number;
  created_at_unix_ms: number;
  ref_count: number;
  labels: Record<string, string>;
  asset_version: string;
  parent_checkpoint_id: string;
  depth: number;
  child_count: number;
  descendant_ref_count: number;
}

export interface CheckpointNode {
  checkpoint: CheckpointInfo;
  children: CheckpointNode[];
}

export interface CreateCheckpointRequest {
  name?: string;
  labels?: Record<string, string>;
}

export interface CreateCheckpointResult {
  checkpoint: CheckpointInfo;
  capture_us: number;
}

export interface ListCheckpointsOptions {
  parent_checkpoint_id?: string;
  ancestor_checkpoint_id?: string;
  labels?: Record<string, string>;
}

export interface ForkSandboxRequest {
  name?: string;
  labels?: Record<string, string>;
  prewarm_hot_pages?: boolean;
  network?: NetworkConfig;
  secret_placeholders?: SecretPlaceholderConfig[];
  workspace?: WorkspaceConfig;
  disk?: PersistentDiskConfig;
}

export interface ForkSandboxResult {
  sandbox: SandboxInfo;
  fork_us: number;
}

export interface ForkBatchOptions extends ForkSandboxRequest {
  name_prefix?: string;
}

export interface RolloutPoolOptions extends ForkBatchOptions {
  size: number;
}

export interface RemoveCheckpointOptions {
  force?: boolean;
  recursive?: boolean;
}

export interface RemoveCheckpointResult {
  removed: boolean;
  removed_checkpoint_ids: string[];
}

export interface UpdateSandboxNetworkResult {
  sandbox: SandboxInfo;
  network: SandboxNetworkInfo | null;
}

export interface ReloadSecretsRequest {
  secrets?: SecretPlaceholderConfig[];
}

export interface ReloadSecretsResult {
  sandbox: SandboxInfo;
  network: SandboxNetworkInfo | null;
  reloaded_secret_names: string[];
}

export interface CommandExit {
  exit_code: number;
  signal: number;
  status: CommandExitStatus;
  duration_ms: number;
  error_message?: string;
}

export interface PtySessionInfo {
  session_id: string;
  sandbox_id: string;
  state: PtySessionState;
  argv: string[];
  cols: number;
  rows: number;
  term: string;
  created_at_unix_ms: number;
  last_attached_unix_ms: number;
  buffered_bytes: number;
  detach_on_disconnect: boolean;
  exit?: CommandExit | null;
}

export interface ClosePtySessionResult {
  sandbox_id: string;
  session_id: string;
  closed: boolean;
}

export interface DiskInfo {
  id: string;
  logical_bytes: number;
  allocated_bytes: number;
  created_at_unix_ms: number;
  label: string;
  attached_sandbox_id: string;
  snapshots: string[];
}

export interface CreateDiskRequest {
  id: string;
  size_bytes: number;
  label?: string;
}

export interface DeleteDiskResult {
  disk_id?: string;
  removed?: boolean;
}

export interface SnapshotDiskRequest {
  snapshot_id: string;
}

export interface DiskSnapshotResult {
  disk_id: string;
  snapshot_id: string;
  clone_method: DiskCloneMethod;
  logical_bytes: number;
  allocated_bytes: number;
}

export interface CloneDiskRequest {
  new_disk_id: string;
  source_snapshot_id?: string;
}

export interface DiskCloneResult {
  disk: DiskInfo;
  clone_method: DiskCloneMethod;
}

export interface RollbackDiskRequest {
  snapshot_id: string;
}

export interface DiskRollbackResult {
  disk: DiskInfo;
  clone_method: DiskCloneMethod;
}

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
  branch: string;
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

function compareCheckpointOrder(a: CheckpointInfo, b: CheckpointInfo): number {
  if (a.created_at_unix_ms !== b.created_at_unix_ms) {
    return a.created_at_unix_ms - b.created_at_unix_ms;
  }
  if (a.id < b.id) {
    return -1;
  }
  if (a.id > b.id) {
    return 1;
  }
  return 0;
}

export function buildCheckpointTree(checkpoints: readonly CheckpointInfo[]): CheckpointNode[] {
  const byId = new Map<string, CheckpointInfo>();
  for (const cp of checkpoints) {
    byId.set(cp.id, cp);
  }

  const childrenMap = new Map<string, CheckpointInfo[]>();
  const roots: CheckpointInfo[] = [];

  for (const cp of checkpoints) {
    if (
      cp.parent_checkpoint_id &&
      cp.parent_checkpoint_id !== cp.id &&
      byId.has(cp.parent_checkpoint_id)
    ) {
      const siblings = childrenMap.get(cp.parent_checkpoint_id);
      if (siblings) {
        siblings.push(cp);
      } else {
        childrenMap.set(cp.parent_checkpoint_id, [cp]);
      }
    } else {
      roots.push(cp);
    }
  }

  roots.sort(compareCheckpointOrder);
  for (const kids of childrenMap.values()) {
    kids.sort(compareCheckpointOrder);
  }

  const visited = new Set<string>();

  const build = (cp: CheckpointInfo): CheckpointNode => {
    visited.add(cp.id);
    const kids = childrenMap.get(cp.id) ?? [];
    const builtChildren: CheckpointNode[] = [];
    for (const kid of kids) {
      if (!visited.has(kid.id)) {
        builtChildren.push(build(kid));
      }
    }
    return { checkpoint: cp, children: builtChildren };
  };

  const forest: CheckpointNode[] = [];
  for (const root of roots) {
    if (!visited.has(root.id)) {
      forest.push(build(root));
    }
  }

  // Fallback pass so disconnected parent cycles are preserved deterministically.
  const remaining = checkpoints.filter((cp) => !visited.has(cp.id)).sort(compareCheckpointOrder);
  for (const cp of remaining) {
    if (!visited.has(cp.id)) {
      forest.push(build(cp));
    }
  }

  return forest;
}

export function decodeOutputBase64(b64: string): Uint8Array {
  if (!b64) {
    return new Uint8Array(0);
  }
  return Uint8Array.from(Buffer.from(b64, "base64"));
}

export function isRunSuccess(result: RunCommandResult): boolean {
  return (
    result.status === CommandExitStatus.EXITED &&
    result.exit_code === 0 &&
    !result.timed_out &&
    !result.cancelled
  );
}

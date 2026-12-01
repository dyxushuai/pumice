export { buildCheckpointTree, decodeOutputBase64, isRunSuccess } from "./helpers.js";
export {
  type DeleteWorkspaceBranchResult,
  type DiffWorkspaceRequest,
  type ForkWorkspaceBranchRequest,
  type MergeBackWorkspaceRequest,
  type SnapshotWorkspaceRequest,
  type SyncWorkspaceFromSandboxRequest,
  type SyncWorkspaceToSandboxRequest,
  type WorkspaceBranchInfo,
  type WorkspaceCommitInfo,
  type WorkspaceDiffEntry,
  WorkspaceDiffKind,
  type WorkspaceDiffResult,
  type WorkspaceDiffStats,
  type WorkspaceDriftEntry,
  WorkspaceDriftPolicy,
  WorkspaceGitMergeMode,
  type WorkspaceMergeBackResult,
  type WorkspaceSnapshotResult,
  type WorkspaceSyncFromResult,
  type WorkspaceSyncToResult,
} from "./types_workspace.js";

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

export const CopyFormat = {
  SINGLE_FILE: "single_file",
  TAR: "tar",
  TAR_GZ: "tar_gz",
} as const;
export type CopyFormat = (typeof CopyFormat)[keyof typeof CopyFormat];

export type CopyArchiveFormat = typeof CopyFormat.TAR | typeof CopyFormat.TAR_GZ;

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

export interface CgroupDiagnostics {
  state: "writable" | "degraded_read_only_or_restricted" | "unavailable";
  cgroup_mount: string;
  self_cgroup_path: string | null;
  delegation_root: string | null;
  available_controllers: string[];
  delegated_controllers: string[];
  cpu_enforced: boolean;
  memory_enforced: boolean;
  io_enforced: boolean;
  in_lxc_container: boolean;
  reason: string | null;
}

export interface HostDiagnostics {
  host_arch: string;
  wire_protocol_version: number;
  asset_version: string;
  assets_ready: boolean;
  kvm_error: string | null;
  assets_error: string | null;
  default_vcpu_count: number;
  default_mem_size_mib: number;
  default_command_timeout_ms: number;
  cgroup: CgroupDiagnostics;
}

export interface Capabilities {
  kvm_available: boolean;
  kvm_device_path: string;
  vmm_bin: string | null;
  assets_dir: string;
  assets_valid: boolean;
  daemon_version: string;
  api_version: string;
  capability_flags: CapabilityFlags;
  active_sandboxes: number;
  stored_checkpoints: number;
  spare_pool_warm: number;
  rootfs_fs_mode: string;
  host: HostDiagnostics;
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
  disk_id?: string;
  mount_path?: string;
  read_only?: boolean;
  cache_key?: string;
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
  cache_key?: string;
  ephemeral?: boolean;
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

export interface RunStreamStdoutEvent {
  type: "stdout";
  data_b64: string;
  data: string;
}

export interface RunStreamStderrEvent {
  type: "stderr";
  data_b64: string;
  data: string;
}

export interface RunStreamExitEvent {
  type: "exit";
  exit_code: number;
  signal: number;
  status: CommandExitStatus;
  timed_out: boolean;
  cancelled: boolean;
  error_message: string;
  duration_ms: number;
}

export interface RunStreamErrorEvent {
  type: "error";
  code: string;
  message: string;
}

export type RunStreamEvent =
  | RunStreamStdoutEvent
  | RunStreamStderrEvent
  | RunStreamExitEvent
  | RunStreamErrorEvent;

export interface CopyToSandboxResult {
  bytes_written: number;
  files_transferred?: number;
}

export interface CopyFromSandboxResult {
  data: Uint8Array;
  format: CopyFormat;
  mode: number;
  total_bytes: number;
}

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
  deleted: boolean;
}

export interface SnapshotDiskRequest {
  snapshot_id: string;
}

export interface DiskSnapshotResult {
  disk: DiskInfo;
  snapshot_id: string;
  clone_method: DiskCloneMethod;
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

export interface CacheBaseInfo {
  key: string;
  digest_sha256: string;
  logical_bytes: number;
  allocated_bytes: number;
  block_size: number;
}

export interface PromoteCacheBaseRequest {
  source_disk_id: string;
  cache_key: string;
}

export interface DeleteCacheBaseResult {
  cache_key: string;
  deleted: boolean;
}

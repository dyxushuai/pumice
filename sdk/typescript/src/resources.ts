import { InvalidArgumentError } from "./errors.js";
import type { HttpTransport, RequestOptions } from "./http.js";
import {
  type CacheBaseInfo,
  type CloneDiskRequest,
  type CreateDiskRequest,
  type DeleteCacheBaseResult,
  type DeleteDiskResult,
  type DeleteWorkspaceBranchResult,
  type DiffWorkspaceRequest,
  type DiskCloneResult,
  type DiskInfo,
  type DiskRollbackResult,
  type DiskSnapshotResult,
  type MergeBackWorkspaceRequest,
  type PromoteCacheBaseRequest,
  type RollbackDiskRequest,
  type SnapshotDiskRequest,
  type SnapshotWorkspaceRequest,
  type SyncWorkspaceFromSandboxRequest,
  type SyncWorkspaceToSandboxRequest,
  type WorkspaceBranchInfo,
  type WorkspaceDiffResult,
  WorkspaceGitMergeMode,
  type WorkspaceMergeBackResult,
  type WorkspaceSnapshotResult,
  type WorkspaceSyncFromResult,
  type WorkspaceSyncToResult,
} from "./types.js";
import { assertNonEmptyIdentifier, resolveNonEmptyHostPath } from "./validation.js";

export async function listDisks(
  http: HttpTransport,
  options?: RequestOptions,
): Promise<DiskInfo[]> {
  const resp = await http.requestJson<{ disks: DiskInfo[] }>("GET", "/v1/disks", {
    requestOptions: options,
  });
  return resp.disks;
}

export async function createDisk(
  http: HttpTransport,
  request: CreateDiskRequest,
  options?: RequestOptions,
): Promise<DiskInfo> {
  assertNonEmptyIdentifier(request.id, "disk_id");
  if (!Number.isInteger(request.size_bytes) || request.size_bytes <= 0) {
    throw new InvalidArgumentError(`size_bytes must be > 0, got ${request.size_bytes}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  const payload: Record<string, unknown> = {
    id: request.id,
    size_bytes: request.size_bytes,
  };
  if (request.label !== undefined) {
    payload.label = request.label;
  }
  const resp = await http.requestJson<{ disk: DiskInfo }>("POST", "/v1/disks", {
    body: payload,
    requestOptions: options,
  });
  return resp.disk;
}

export async function getDisk(
  http: HttpTransport,
  diskId: string,
  options?: RequestOptions,
): Promise<DiskInfo> {
  assertNonEmptyIdentifier(diskId, "disk_id");
  const resp = await http.requestJson<{ disk: DiskInfo }>(
    "GET",
    `/v1/disks/${encodeURIComponent(diskId)}`,
    { requestOptions: options },
  );
  return resp.disk;
}

export async function deleteDisk(
  http: HttpTransport,
  diskId: string,
  options?: RequestOptions,
): Promise<DeleteDiskResult> {
  assertNonEmptyIdentifier(diskId, "disk_id");
  return await http.requestJson<DeleteDiskResult>(
    "DELETE",
    `/v1/disks/${encodeURIComponent(diskId)}`,
    { requestOptions: options },
  );
}

export async function snapshotDisk(
  http: HttpTransport,
  diskId: string,
  snapshotId: string,
  options?: RequestOptions,
): Promise<DiskSnapshotResult> {
  assertNonEmptyIdentifier(diskId, "disk_id");
  assertNonEmptyIdentifier(snapshotId, "snapshot_id");
  const body: SnapshotDiskRequest = { snapshot_id: snapshotId };
  return await http.requestJson<DiskSnapshotResult>(
    "POST",
    `/v1/disks/${encodeURIComponent(diskId)}/snapshot`,
    {
      body,
      requestOptions: options,
    },
  );
}

export async function cloneDisk(
  http: HttpTransport,
  sourceDiskId: string,
  newDiskId: string,
  options: { source_snapshot_id?: string } & RequestOptions = {},
): Promise<DiskCloneResult> {
  assertNonEmptyIdentifier(sourceDiskId, "source_disk_id");
  assertNonEmptyIdentifier(newDiskId, "new_disk_id");
  if (options.source_snapshot_id !== undefined && options.source_snapshot_id.trim().length === 0) {
    throw new InvalidArgumentError("source_snapshot_id must not be whitespace", {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  const body: CloneDiskRequest = {
    new_disk_id: newDiskId,
    ...(options.source_snapshot_id !== undefined
      ? { source_snapshot_id: options.source_snapshot_id }
      : {}),
  };
  return await http.requestJson<DiskCloneResult>(
    "POST",
    `/v1/disks/${encodeURIComponent(sourceDiskId)}/clone`,
    {
      body,
      requestOptions: options,
    },
  );
}

export async function rollbackDisk(
  http: HttpTransport,
  diskId: string,
  snapshotId: string,
  options?: RequestOptions,
): Promise<DiskRollbackResult> {
  assertNonEmptyIdentifier(diskId, "disk_id");
  assertNonEmptyIdentifier(snapshotId, "snapshot_id");
  const body: RollbackDiskRequest = { snapshot_id: snapshotId };
  return await http.requestJson<DiskRollbackResult>(
    "POST",
    `/v1/disks/${encodeURIComponent(diskId)}/rollback`,
    {
      body,
      requestOptions: options,
    },
  );
}

export async function listCaches(
  http: HttpTransport,
  options?: RequestOptions,
): Promise<CacheBaseInfo[]> {
  const resp = await http.requestJson<{ caches: CacheBaseInfo[] }>("GET", "/v1/caches", {
    requestOptions: options,
  });
  return resp.caches;
}

export async function promoteCache(
  http: HttpTransport,
  sourceDiskId: string,
  cacheKey: string,
  options?: RequestOptions,
): Promise<CacheBaseInfo> {
  assertNonEmptyIdentifier(sourceDiskId, "source_disk_id");
  assertNonEmptyIdentifier(cacheKey, "cache_key");
  const body: PromoteCacheBaseRequest = {
    source_disk_id: sourceDiskId,
    cache_key: cacheKey,
  };
  const resp = await http.requestJson<{ cache: CacheBaseInfo }>("POST", "/v1/caches", {
    body,
    requestOptions: options,
  });
  return resp.cache;
}

export async function deleteCache(
  http: HttpTransport,
  cacheKey: string,
  options?: RequestOptions,
): Promise<DeleteCacheBaseResult> {
  assertNonEmptyIdentifier(cacheKey, "cache_key");
  return await http.requestJson<DeleteCacheBaseResult>(
    "DELETE",
    `/v1/caches/${encodeURIComponent(cacheKey)}`,
    { requestOptions: options },
  );
}

export async function listWorkspaceBranches(
  http: HttpTransport,
  options?: RequestOptions,
): Promise<WorkspaceBranchInfo[]> {
  const resp = await http.requestJson<{ branches: WorkspaceBranchInfo[] }>(
    "GET",
    "/v1/workspaces/branches",
    { requestOptions: options },
  );
  return resp.branches;
}

export async function snapshotWorkspace(
  http: HttpTransport,
  request: SnapshotWorkspaceRequest,
  options?: RequestOptions,
): Promise<WorkspaceSnapshotResult> {
  const hostPath = resolveNonEmptyHostPath(request.host_path, "host_path");
  if (
    request.branch !== undefined &&
    request.branch.length > 0 &&
    request.branch.trim().length === 0
  ) {
    throw new InvalidArgumentError("branch must not be whitespace", {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  const payload: Record<string, unknown> = { host_path: hostPath };
  if (request.branch !== undefined) payload.branch = request.branch;
  if (request.message !== undefined) payload.message = request.message;
  if (request.author !== undefined) payload.author = request.author;
  if (request.git_repo !== undefined) payload.git_repo = request.git_repo;

  return await http.requestJson<WorkspaceSnapshotResult>("POST", "/v1/workspaces/snapshot", {
    body: payload,
    requestOptions: options,
  });
}

export async function forkWorkspaceBranch(
  http: HttpTransport,
  sourceBranch: string,
  newBranch: string,
  options?: RequestOptions,
): Promise<WorkspaceBranchInfo> {
  assertNonEmptyIdentifier(sourceBranch, "source_branch");
  assertNonEmptyIdentifier(newBranch, "new_branch");
  const resp = await http.requestJson<{ branch: WorkspaceBranchInfo }>(
    "POST",
    "/v1/workspaces/fork",
    {
      body: { source_branch: sourceBranch, new_branch: newBranch },
      requestOptions: options,
    },
  );
  return resp.branch;
}

export async function deleteWorkspaceBranch(
  http: HttpTransport,
  branch: string,
  options?: RequestOptions,
): Promise<DeleteWorkspaceBranchResult> {
  assertNonEmptyIdentifier(branch, "branch");
  return await http.requestJson<DeleteWorkspaceBranchResult>(
    "DELETE",
    `/v1/workspaces/branches/${encodeURIComponent(branch)}`,
    { requestOptions: options },
  );
}

export async function diffWorkspace(
  http: HttpTransport,
  request: DiffWorkspaceRequest,
  options?: RequestOptions,
): Promise<WorkspaceDiffResult> {
  assertNonEmptyIdentifier(request.base_ref, "base_ref");
  assertNonEmptyIdentifier(request.target_ref, "target_ref");
  if (
    request.context_lines !== undefined &&
    (!Number.isInteger(request.context_lines) || request.context_lines < 0)
  ) {
    throw new InvalidArgumentError(`context_lines must be >= 0, got ${request.context_lines}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  const payload: Record<string, unknown> = {
    base_ref: request.base_ref,
    target_ref: request.target_ref,
  };
  if (request.include_patch !== undefined) payload.include_patch = request.include_patch;
  if (request.context_lines !== undefined) payload.context_lines = request.context_lines;

  return await http.requestJson<WorkspaceDiffResult>("POST", "/v1/workspaces/diff", {
    body: payload,
    requestOptions: options,
  });
}

export async function syncWorkspaceToSandbox(
  http: HttpTransport,
  request: SyncWorkspaceToSandboxRequest,
  options?: RequestOptions,
): Promise<WorkspaceSyncToResult> {
  assertNonEmptyIdentifier(request.sandbox_id, "sandbox_id");
  assertNonEmptyIdentifier(request.branch, "branch");
  const payload: Record<string, unknown> = {
    sandbox_id: request.sandbox_id,
    branch: request.branch,
  };
  if (request.guest_path !== undefined) payload.guest_path = request.guest_path;
  if (request.full_sync !== undefined) payload.full_sync = request.full_sync;

  return await http.requestJson<WorkspaceSyncToResult>("POST", "/v1/workspaces/sync-to", {
    body: payload,
    requestOptions: options,
  });
}

export async function syncWorkspaceFromSandbox(
  http: HttpTransport,
  request: SyncWorkspaceFromSandboxRequest,
  options?: RequestOptions,
): Promise<WorkspaceSyncFromResult> {
  assertNonEmptyIdentifier(request.sandbox_id, "sandbox_id");
  assertNonEmptyIdentifier(request.branch, "branch");
  const payload: Record<string, unknown> = {
    sandbox_id: request.sandbox_id,
    branch: request.branch,
  };
  if (request.guest_path !== undefined) payload.guest_path = request.guest_path;
  if (request.message !== undefined) payload.message = request.message;
  if (request.author !== undefined) payload.author = request.author;

  return await http.requestJson<WorkspaceSyncFromResult>("POST", "/v1/workspaces/sync-from", {
    body: payload,
    requestOptions: options,
  });
}

export async function mergeBackWorkspace(
  http: HttpTransport,
  request: MergeBackWorkspaceRequest,
  options?: RequestOptions,
): Promise<WorkspaceMergeBackResult> {
  assertNonEmptyIdentifier(request.base_ref, "base_ref");
  assertNonEmptyIdentifier(request.target_ref, "target_ref");
  const hostDir = resolveNonEmptyHostPath(request.host_dir, "host_dir");
  if (
    request.git_mode === WorkspaceGitMergeMode.NEW_BRANCH &&
    (!request.git_branch || request.git_branch.trim().length === 0)
  ) {
    throw new InvalidArgumentError("git_branch is required when git_mode is NEW_BRANCH", {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }

  const payload: Record<string, unknown> = {
    base_ref: request.base_ref,
    target_ref: request.target_ref,
    host_dir: hostDir,
  };
  if (request.dry_run !== undefined) payload.dry_run = request.dry_run;
  if (request.drift_policy !== undefined) payload.drift_policy = request.drift_policy;
  if (request.git_mode !== undefined) payload.git_mode = request.git_mode;
  if (request.git_branch !== undefined) payload.git_branch = request.git_branch;
  if (request.git_base_rev !== undefined) payload.git_base_rev = request.git_base_rev;
  if (request.git_allow_dirty !== undefined) payload.git_allow_dirty = request.git_allow_dirty;
  if (request.commit_message !== undefined) payload.commit_message = request.commit_message;
  if (request.author_name !== undefined) payload.author_name = request.author_name;
  if (request.author_email !== undefined) payload.author_email = request.author_email;

  return await http.requestJson<WorkspaceMergeBackResult>("POST", "/v1/workspaces/merge-back", {
    body: payload,
    requestOptions: options,
  });
}

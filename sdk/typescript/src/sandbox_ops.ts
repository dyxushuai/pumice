import type { PumiceClient } from "./client.js";
import { matchesLabels } from "./helpers.js";
import type { HttpTransport, RequestOptions } from "./http.js";
import { SandboxHandle } from "./sandbox.js";
import type {
  CreateCheckpointRequest,
  CreateCheckpointResult,
  CreateSandboxRequest,
  CreateSandboxResponse,
  ListSandboxesOptions,
  RemoveSandboxResponse,
  RollbackResult,
  SandboxInfo,
} from "./types.js";
import {
  assertNonEmptyIdentifier,
  resolveNetworkConfig,
  validateNonNegativeInteger,
  validatePersistentDiskConfig,
  validateWorkspaceConfig,
} from "./validation.js";

export async function createSandboxOp(
  client: PumiceClient,
  http: HttpTransport,
  request: CreateSandboxRequest = {},
  options?: RequestOptions,
): Promise<SandboxHandle> {
  const resolvedNetwork = resolveNetworkConfig(
    request.network,
    request.secret_placeholders,
    request.env,
  );
  const resolvedWorkspace =
    request.workspace !== undefined ? validateWorkspaceConfig(request.workspace) : undefined;
  const resolvedDisk =
    request.disk !== undefined ? validatePersistentDiskConfig(request.disk) : undefined;

  const payload: Record<string, unknown> = {};
  if (request.name !== undefined) payload.name = request.name;
  if (request.vcpu_count !== undefined) {
    payload.vcpu_count = validateNonNegativeInteger(request.vcpu_count, "vcpu_count");
  }
  if (request.mem_size_mib !== undefined) {
    payload.mem_size_mib = validateNonNegativeInteger(request.mem_size_mib, "mem_size_mib");
  }
  if (request.env !== undefined) payload.env = request.env;
  if (request.labels !== undefined) payload.labels = request.labels;
  if (request.assets_dir !== undefined) payload.assets_dir = request.assets_dir;
  if (request.boot_timeout_ms !== undefined) {
    payload.boot_timeout_ms = validateNonNegativeInteger(
      request.boot_timeout_ms,
      "boot_timeout_ms",
    );
  }
  if (resolvedNetwork !== undefined) payload.network = resolvedNetwork;
  if (resolvedWorkspace !== undefined) payload.workspace = resolvedWorkspace;
  if (resolvedDisk !== undefined) payload.disk = resolvedDisk;

  const resp = await http.requestJson<CreateSandboxResponse>("POST", "/v1/sandboxes", {
    body: payload,
    requestOptions: options,
  });
  return new SandboxHandle(client, resp.sandbox, { bootUs: resp.boot_us ?? 0 });
}

export async function listSandboxesOp(
  http: HttpTransport,
  options: ListSandboxesOptions & RequestOptions = {},
): Promise<SandboxInfo[]> {
  const query: Record<string, string | number | boolean | undefined> = {};
  if (options.include_stopped) query.include_stopped = true;
  if (options.parent_checkpoint_id) query.parent_checkpoint_id = options.parent_checkpoint_id;
  if (options.states && options.states.length > 0) query.states = options.states.join(",");

  const resp = await http.requestJson<{ sandboxes: SandboxInfo[] }>("GET", "/v1/sandboxes", {
    query,
    requestOptions: options,
  });
  const sandboxes = resp.sandboxes ?? [];
  return options.labels
    ? sandboxes.filter((sb) => matchesLabels(sb.labels, options.labels))
    : sandboxes;
}

export async function getSandboxOp(
  http: HttpTransport,
  sandboxId: string,
  options?: RequestOptions,
): Promise<SandboxInfo> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  const resp = await http.requestJson<{ sandbox: SandboxInfo }>(
    "GET",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}`,
    { requestOptions: options },
  );
  return resp.sandbox;
}

export async function removeSandboxOp(
  http: HttpTransport,
  sandboxId: string,
  options: { force?: boolean } & RequestOptions = {},
): Promise<boolean> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  const resp = await http.requestJson<RemoveSandboxResponse>(
    "DELETE",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}`,
    { query: options.force ? { force: true } : undefined, requestOptions: options },
  );
  return resp.removed;
}

export async function rollbackSandboxOp(
  http: HttpTransport,
  sandboxId: string,
  options?: RequestOptions,
): Promise<RollbackResult> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  return await http.requestJson<RollbackResult>(
    "POST",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}/rollback`,
    { requestOptions: options },
  );
}

export async function createCheckpointOp(
  http: HttpTransport,
  sandboxId: string,
  request: CreateCheckpointRequest = {},
  options?: RequestOptions,
): Promise<CreateCheckpointResult> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  const payload: Record<string, unknown> = {};
  if (request.name !== undefined) payload.name = request.name;
  if (request.labels !== undefined) payload.labels = request.labels;
  return await http.requestJson<CreateCheckpointResult>(
    "POST",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoints`,
    { body: payload, requestOptions: options },
  );
}

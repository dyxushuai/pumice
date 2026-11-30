import type { PumiceClient } from "./client.js";
import { InvalidArgumentError } from "./errors.js";
import { matchesLabels } from "./helpers.js";
import type { HttpTransport, RequestOptions } from "./http.js";
import { SandboxHandle } from "./sandbox.js";
import type {
  CheckpointInfo,
  ClosePtySessionResult,
  ForkBatchOptions,
  ForkSandboxRequest,
  ForkSandboxResult,
  ListCheckpointsOptions,
  NetworkConfig,
  PtySessionInfo,
  ReloadSecretsRequest,
  ReloadSecretsResult,
  RemoveCheckpointOptions,
  RemoveCheckpointResult,
  SecretPlaceholderConfig,
  UpdateSandboxNetworkResult,
} from "./types.js";
import {
  assertNonEmptyIdentifier,
  resolveNetworkConfig,
  validatePersistentDiskConfig,
  validateSecretsList,
  validateWorkspaceConfig,
} from "./validation.js";

export interface ClosePtySessionInternalOptions extends Omit<RequestOptions, "signal"> {
  signal?: number;
  abortSignal?: AbortSignal;
}

export async function updateSandboxNetworkOp(
  http: HttpTransport,
  sandboxId: string,
  network: NetworkConfig | null,
  options: { secret_placeholders?: SecretPlaceholderConfig[] } & RequestOptions = {},
): Promise<UpdateSandboxNetworkResult> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  if (network === null) {
    if (options.secret_placeholders && options.secret_placeholders.length > 0) {
      throw new InvalidArgumentError(
        "secret_placeholders cannot be provided when network is null",
        { code: "INVALID_ARGUMENT", httpStatus: 0 },
      );
    }
    return await http.requestJson<UpdateSandboxNetworkResult>(
      "PUT",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/network`,
      { body: { network: null }, requestOptions: options },
    );
  }
  const resolved = resolveNetworkConfig(network, options.secret_placeholders);
  if (resolved === undefined) {
    throw new InvalidArgumentError("network or secret_placeholders must be provided", {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  return await http.requestJson<UpdateSandboxNetworkResult>(
    "PUT",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}/network`,
    { body: { network: resolved }, requestOptions: options },
  );
}

export async function reloadSecretsOp(
  http: HttpTransport,
  sandboxId: string,
  request: ReloadSecretsRequest = {},
  options?: RequestOptions,
): Promise<ReloadSecretsResult> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  const payload: Record<string, unknown> = {};
  if (request.secrets !== undefined) {
    payload.secrets = validateSecretsList(request.secrets);
  }
  return await http.requestJson<ReloadSecretsResult>(
    "POST",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}/reload-secrets`,
    { body: payload, requestOptions: options },
  );
}

export async function listPtySessionsOp(
  http: HttpTransport,
  sandboxId: string,
  options?: RequestOptions,
): Promise<PtySessionInfo[]> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  const resp = await http.requestJson<{ sessions: PtySessionInfo[] }>(
    "GET",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}/pty-sessions`,
    { requestOptions: options },
  );
  return resp.sessions;
}

export async function closePtySessionOp(
  http: HttpTransport,
  sandboxId: string,
  sessionId: string,
  options: ClosePtySessionInternalOptions = {},
): Promise<ClosePtySessionResult> {
  assertNonEmptyIdentifier(sandboxId, "sandbox_id");
  assertNonEmptyIdentifier(sessionId, "session_id");
  if (options.signal !== undefined && (!Number.isInteger(options.signal) || options.signal < 0)) {
    throw new InvalidArgumentError(`signal must be >= 0, got ${options.signal}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  return await http.requestJson<ClosePtySessionResult>(
    "DELETE",
    `/v1/sandboxes/${encodeURIComponent(sandboxId)}/pty-sessions/${encodeURIComponent(sessionId)}`,
    {
      query:
        options.signal !== undefined && options.signal > 0 ? { signal: options.signal } : undefined,
      requestOptions: {
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.abortSignal ? { signal: options.abortSignal } : {}),
      },
    },
  );
}

export async function listCheckpointsOp(
  http: HttpTransport,
  options: ListCheckpointsOptions & RequestOptions = {},
): Promise<CheckpointInfo[]> {
  const query: Record<string, string | undefined> = {};
  if (options.parent_checkpoint_id) query.parent_checkpoint_id = options.parent_checkpoint_id;
  if (options.ancestor_checkpoint_id) query.ancestor_checkpoint_id = options.ancestor_checkpoint_id;
  const resp = await http.requestJson<{ checkpoints: CheckpointInfo[] }>("GET", "/v1/checkpoints", {
    query,
    requestOptions: options,
  });
  const checkpoints = resp.checkpoints ?? [];
  return options.labels
    ? checkpoints.filter((cp) => matchesLabels(cp.labels, options.labels))
    : checkpoints;
}

export async function forkSandboxOp(
  client: PumiceClient,
  http: HttpTransport,
  checkpointId: string,
  request: ForkSandboxRequest = {},
  options?: RequestOptions,
): Promise<SandboxHandle> {
  assertNonEmptyIdentifier(checkpointId, "checkpoint_id");
  const resolvedNetwork = resolveNetworkConfig(request.network, request.secret_placeholders);
  const resolvedWorkspace =
    request.workspace !== undefined ? validateWorkspaceConfig(request.workspace) : undefined;
  const resolvedDisk =
    request.disk !== undefined ? validatePersistentDiskConfig(request.disk) : undefined;

  const payload: Record<string, unknown> = {};
  if (request.name !== undefined) payload.name = request.name;
  if (request.labels !== undefined) payload.labels = request.labels;
  if (request.prewarm_hot_pages !== undefined) {
    payload.prewarm_hot_pages = request.prewarm_hot_pages;
  }
  if (resolvedNetwork !== undefined) payload.network = resolvedNetwork;
  if (resolvedWorkspace !== undefined) payload.workspace = resolvedWorkspace;
  if (resolvedDisk !== undefined) payload.disk = resolvedDisk;

  const resp = await http.requestJson<ForkSandboxResult>(
    "POST",
    `/v1/checkpoints/${encodeURIComponent(checkpointId)}/fork`,
    { body: payload, requestOptions: options },
  );
  return new SandboxHandle(client, resp.sandbox, { forkUs: resp.fork_us });
}

export async function forkBatchOp(
  client: PumiceClient,
  http: HttpTransport,
  checkpointId: string,
  count: number,
  options: ForkBatchOptions & RequestOptions = {},
): Promise<SandboxHandle[]> {
  assertNonEmptyIdentifier(checkpointId, "checkpoint_id");
  if (!Number.isInteger(count) || count < 0) {
    throw new InvalidArgumentError(`count must be >= 0, got ${count}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  if (count === 0) return [];

  const { name_prefix = "sibling", timeoutMs, signal, ...forkFields } = options;
  const reqOpts: RequestOptions = {
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(signal ? { signal } : {}),
  };

  const settled = await Promise.allSettled(
    Array.from({ length: count }, (_, idx) =>
      forkSandboxOp(
        client,
        http,
        checkpointId,
        { ...forkFields, ...(name_prefix ? { name: `${name_prefix}-${idx}` } : {}) },
        reqOpts,
      ),
    ),
  );

  const created: SandboxHandle[] = [];
  let hasError = false;
  let firstError: unknown;
  for (const item of settled) {
    if (item.status === "fulfilled") created.push(item.value);
    else if (!hasError) {
      hasError = true;
      firstError = item.reason;
    }
  }

  if (hasError) {
    await Promise.allSettled(created.map((sb) => sb.remove({ force: true })));
    throw firstError;
  }
  return created;
}

export async function removeCheckpointOp(
  http: HttpTransport,
  checkpointId: string,
  options: RemoveCheckpointOptions & RequestOptions = {},
): Promise<RemoveCheckpointResult> {
  assertNonEmptyIdentifier(checkpointId, "checkpoint_id");
  const query: Record<string, boolean | undefined> = {};
  if (options.force) query.force = true;
  if (options.recursive) query.recursive = true;
  return await http.requestJson<RemoveCheckpointResult>(
    "DELETE",
    `/v1/checkpoints/${encodeURIComponent(checkpointId)}`,
    { query, requestOptions: options },
  );
}

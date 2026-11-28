import {
  InvalidArgumentError,
  PumiceError,
  PumiceTimeoutError,
  SandboxNotFoundError,
  UnavailableError,
  parseHttpError,
} from "./errors.js";
import {
  type Capabilities,
  type CheckpointInfo,
  type CheckpointNode,
  type CloneDiskRequest,
  type ClosePtySessionResult,
  type CreateCheckpointRequest,
  type CreateCheckpointResult,
  type CreateDiskRequest,
  type CreateSandboxRequest,
  type CreateSandboxResponse,
  type DeleteDiskResult,
  type DeleteWorkspaceBranchResult,
  type DiffWorkspaceRequest,
  type DiskCloneResult,
  type DiskInfo,
  type DiskRollbackResult,
  type DiskSnapshotResult,
  type ForkBatchOptions,
  type ForkSandboxRequest,
  type ForkSandboxResult,
  type HealthzResponse,
  type ListCheckpointsOptions,
  type ListSandboxesOptions,
  type MergeBackWorkspaceRequest,
  type NetworkConfig,
  type PtySessionInfo,
  type ReloadSecretsRequest,
  type ReloadSecretsResult,
  type RemoveCheckpointOptions,
  type RemoveCheckpointResult,
  type RemoveSandboxResponse,
  type RollbackDiskRequest,
  type RollbackResult,
  type RolloutPoolOptions,
  type RunCommandRequest,
  type RunCommandResult,
  type SandboxDiskInfo,
  type SandboxInfo,
  type SandboxNetworkInfo,
  type SandboxWorkspaceInfo,
  type SecretPlaceholderConfig,
  type SnapshotDiskRequest,
  type SnapshotWorkspaceRequest,
  type SyncWorkspaceFromSandboxRequest,
  type SyncWorkspaceToSandboxRequest,
  type UpdateSandboxNetworkResult,
  type WorkspaceBranchInfo,
  type WorkspaceDiffResult,
  WorkspaceGitMergeMode,
  type WorkspaceMergeBackResult,
  type WorkspaceSnapshotResult,
  type WorkspaceSyncFromResult,
  type WorkspaceSyncToResult,
  buildCheckpointTree,
} from "./types.js";
import {
  assertNonEmptyIdentifier,
  resolveNetworkConfig,
  resolveNonEmptyHostPath,
  validatePersistentDiskConfig,
  validateSandboxEnv,
  validateSecretsList,
  validateWorkspaceConfig,
} from "./validation.js";

const DEFAULT_BASE_URL = "http://127.0.0.1:8080";
const DEFAULT_TIMEOUT_MS = 60_000;

export type FetchLike = typeof globalThis.fetch;

export interface PumiceClientOptions {
  baseUrl?: string;
  authToken?: string;
  timeoutMs?: number;
  fetch?: FetchLike;
}

export interface RequestOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface ClosePtySessionOptions extends Omit<RequestOptions, "signal"> {
  signal?: number;
  abortSignal?: AbortSignal;
}

function readEnv(name: string): string | undefined {
  const env = globalThis.process?.env;
  if (!env) {
    return undefined;
  }
  const value = env[name];
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    throw new InvalidArgumentError("baseUrl must not be empty", {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (cause) {
    throw new InvalidArgumentError(`Invalid baseUrl: ${trimmed}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
      cause,
    });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new InvalidArgumentError(`baseUrl must use http: or https:, got ${parsed.protocol}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new InvalidArgumentError(
      `baseUrl must not include query parameters or fragments: ${trimmed}`,
      {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      },
    );
  }
  return parsed.toString().replace(/\/+$/, "");
}

function validateNonNegativeInteger(value: number, fieldName: string): number {
  if (!Number.isInteger(value) || value < 0) {
    throw new InvalidArgumentError(`${fieldName} must be a non-negative integer, got ${value}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  return value;
}

function matchesLabels(
  actual: Record<string, string> | undefined,
  expected: Record<string, string> | undefined,
): boolean {
  if (!expected) {
    return true;
  }
  const entries = Object.entries(expected);
  if (entries.length === 0) {
    return true;
  }
  if (!actual) {
    return false;
  }
  return entries.every(([key, value]) => Object.hasOwn(actual, key) && actual[key] === value);
}

function validateTimeoutMs(timeoutMs: number | undefined, fallback: number): number {
  if (timeoutMs === undefined) {
    return fallback;
  }
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new InvalidArgumentError(`timeoutMs must be > 0, got ${timeoutMs}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  return timeoutMs;
}

export class SandboxHandle implements AsyncDisposable {
  private readonly client: PumiceClient;
  info: SandboxInfo;
  readonly bootUs: number;
  readonly forkUs: number;
  private removed = false;
  private removePromise: Promise<boolean> | null = null;

  constructor(
    client: PumiceClient,
    info: SandboxInfo,
    meta: { bootUs?: number; forkUs?: number } = {},
  ) {
    this.client = client;
    this.info = info;
    this.bootUs = meta.bootUs ?? 0;
    this.forkUs = meta.forkUs ?? 0;
  }

  get id(): string {
    return this.info.id;
  }

  get network(): SandboxNetworkInfo | null {
    return this.info.network ?? null;
  }

  get secretPlaceholders(): Record<string, string> {
    if (!this.info.network?.secret_placeholders) {
      return {};
    }
    return { ...this.info.network.secret_placeholders };
  }

  get workspace(): SandboxWorkspaceInfo | null {
    return this.info.workspace ?? null;
  }

  get disk(): SandboxDiskInfo | null {
    return this.info.disk ?? null;
  }

  async refresh(options?: RequestOptions): Promise<SandboxInfo> {
    this.info = await this.client.getSandbox(this.id, options);
    return this.info;
  }

  async run(
    argv: string[],
    options: Omit<RunCommandRequest, "argv"> & RequestOptions = {},
  ): Promise<RunCommandResult> {
    const secretNames = new Set<string>(this.info.network?.secret_names ?? []);
    for (const key of Object.keys(this.info.network?.secret_placeholders ?? {})) {
      secretNames.add(key);
    }
    validateSandboxEnv(options.env, {
      hasNetwork: this.info.network?.enabled === true,
      secretNames: Array.from(secretNames),
    });
    const { timeoutMs, signal, ...runFields } = options;
    return await this.client.runCommand(
      this.id,
      { argv, ...runFields },
      { ...(timeoutMs !== undefined ? { timeoutMs } : {}), ...(signal ? { signal } : {}) },
    );
  }

  async rollback(options?: RequestOptions): Promise<RollbackResult> {
    const res = await this.client.rollbackSandbox(this.id, options);
    this.info = res.sandbox;
    return res;
  }

  async checkpoint(
    request?: CreateCheckpointRequest,
    options?: RequestOptions,
  ): Promise<CreateCheckpointResult> {
    return await this.client.createCheckpoint(this.id, request, options);
  }

  async updateNetwork(
    network: NetworkConfig | null,
    options: { secret_placeholders?: SecretPlaceholderConfig[] } & RequestOptions = {},
  ): Promise<UpdateSandboxNetworkResult> {
    const res = await this.client.updateSandboxNetwork(this.id, network, options);
    this.info = res.sandbox;
    return res;
  }

  async reloadSecrets(
    request?: ReloadSecretsRequest,
    options?: RequestOptions,
  ): Promise<ReloadSecretsResult> {
    const res = await this.client.reloadSecrets(this.id, request, options);
    this.info = res.sandbox;
    return res;
  }

  async listPtySessions(options?: RequestOptions): Promise<PtySessionInfo[]> {
    return await this.client.listPtySessions(this.id, options);
  }

  async closePtySession(
    sessionId: string,
    options?: ClosePtySessionOptions,
  ): Promise<ClosePtySessionResult> {
    return await this.client.closePtySession(this.id, sessionId, options);
  }

  async workspacePush(
    branch: string,
    options: { guest_path?: string; full_sync?: boolean } & RequestOptions = {},
  ): Promise<WorkspaceSyncToResult> {
    const { timeoutMs, signal, ...syncFields } = options;
    return await this.client.syncWorkspaceToSandbox(
      { sandbox_id: this.id, branch, ...syncFields },
      { ...(timeoutMs !== undefined ? { timeoutMs } : {}), ...(signal ? { signal } : {}) },
    );
  }

  async workspacePull(
    branch: string,
    options: { guest_path?: string; message?: string; author?: string } & RequestOptions = {},
  ): Promise<WorkspaceSyncFromResult> {
    const { timeoutMs, signal, ...syncFields } = options;
    return await this.client.syncWorkspaceFromSandbox(
      { sandbox_id: this.id, branch, ...syncFields },
      { ...(timeoutMs !== undefined ? { timeoutMs } : {}), ...(signal ? { signal } : {}) },
    );
  }

  private async executeRemove(options: { force?: boolean } & RequestOptions): Promise<boolean> {
    try {
      const removed = await this.client.removeSandbox(this.id, {
        force: options.force ?? true,
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.signal ? { signal: options.signal } : {}),
      });
      if (removed) {
        this.removed = true;
      }
      return removed;
    } catch (err) {
      if (err instanceof SandboxNotFoundError) {
        this.removed = true;
        return false;
      }
      throw err;
    }
  }

  async remove(options: { force?: boolean } & RequestOptions = { force: true }): Promise<boolean> {
    if (this.removed) {
      return true;
    }
    const force = options.force ?? true;
    if (force && this.removePromise) {
      return await this.removePromise;
    }
    const pending = this.executeRemove(options);
    if (force) {
      this.removePromise = pending;
    }
    try {
      return await pending;
    } finally {
      if (this.removePromise === pending) {
        this.removePromise = null;
      }
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.remove({ force: true });
  }
}

export class RolloutPool implements AsyncDisposable {
  private readonly client: PumiceClient;
  private readonly checkpointId: string;
  private readonly size: number;
  private readonly forkOptions: ForkBatchOptions;
  private activeSandboxes: SandboxHandle[] = [];
  private startPromise: Promise<this> | null = null;
  private closePromise: Promise<void> | null = null;
  private mapQueue: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(client: PumiceClient, checkpointId: string, options: RolloutPoolOptions) {
    assertNonEmptyIdentifier(checkpointId, "checkpoint_id");
    if (!Number.isInteger(options.size) || options.size < 1) {
      throw new InvalidArgumentError(`RolloutPool size must be >= 1, got ${options.size}`, {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    this.client = client;
    this.checkpointId = checkpointId;
    this.size = options.size;
    const { size: _size, ...rest } = options;
    this.forkOptions = {
      name_prefix: "rollout",
      ...rest,
    };
  }

  get sandboxes(): SandboxHandle[] {
    return [...this.activeSandboxes];
  }

  async start(options?: RequestOptions): Promise<this> {
    if (this.closed) {
      throw new Error("RolloutPool is closed");
    }
    if (this.activeSandboxes.length > 0) {
      return this;
    }
    if (this.startPromise) {
      return await this.startPromise;
    }

    const pending = (async () => {
      const forked = await this.client.forkBatch(this.checkpointId, this.size, {
        ...this.forkOptions,
        ...(options?.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options?.signal ? { signal: options.signal } : {}),
      });
      if (this.closed) {
        await Promise.allSettled(forked.map((sb) => sb.remove({ force: true })));
        throw new Error("RolloutPool is closed");
      }
      this.activeSandboxes = forked;
      return this;
    })();

    this.startPromise = pending;
    try {
      return await pending;
    } finally {
      if (this.startPromise === pending) {
        this.startPromise = null;
      }
    }
  }

  async map<T, R>(
    items: Iterable<T>,
    fn: (sandbox: SandboxHandle, item: T, index: number) => Promise<R> | R,
    options: { rollbackBetween?: boolean; requestOptions?: RequestOptions } = {},
  ): Promise<R[]> {
    if (this.closed) {
      throw new Error("RolloutPool is closed");
    }
    const itemList = Array.from(items);
    if (itemList.length === 0) {
      return [];
    }

    let releaseLock!: () => void;
    const prev = this.mapQueue;
    this.mapQueue = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });
    await prev;

    try {
      if (this.closed) {
        throw new Error("RolloutPool is closed");
      }
      if (this.activeSandboxes.length === 0) {
        await this.start(options.requestOptions);
      }
      if (this.activeSandboxes.length === 0) {
        throw new Error("RolloutPool has no available sandboxes");
      }

      const rollbackBetween = options.rollbackBetween ?? true;
      const workerCount = Math.min(this.activeSandboxes.length, itemList.length);
      const slots: Array<SandboxHandle | null> = [...this.activeSandboxes];
      const results = new Array<R>(itemList.length);
      let nextIdx = 0;
      let stop = false;
      let hasError = false;
      let firstError: unknown;

      const recordError = (err: unknown): void => {
        if (!hasError) {
          hasError = true;
          firstError = err;
        }
        stop = true;
      };

      const runWorker = async (slotIdx: number): Promise<void> => {
        const sb = slots[slotIdx];
        if (!sb) {
          return;
        }
        while (!stop && !this.closed) {
          if (nextIdx >= itemList.length) {
            return;
          }
          const idx = nextIdx;
          nextIdx += 1;
          const item = itemList[idx] as T;

          let fnFailed = false;
          try {
            results[idx] = await fn(sb, item, idx);
          } catch (err) {
            fnFailed = true;
            recordError(err);
          }

          if (rollbackBetween && !this.closed) {
            try {
              await sb.rollback(options.requestOptions);
            } catch (rbErr) {
              slots[slotIdx] = null;
              await sb.remove({ force: true }).catch(() => undefined);
              if (!fnFailed) {
                recordError(rbErr);
              }
              return;
            }
          }

          if (fnFailed) {
            return;
          }
        }
      };

      try {
        const workers: Promise<void>[] = [];
        for (let i = 0; i < workerCount; i += 1) {
          workers.push(runWorker(i));
        }
        await Promise.all(workers);
      } finally {
        if (this.closed) {
          this.activeSandboxes = [];
        } else {
          this.activeSandboxes = slots.filter((sb): sb is SandboxHandle => sb !== null);
        }
      }

      if (hasError) {
        throw firstError;
      }
      return results;
    } finally {
      releaseLock();
    }
  }

  async close(): Promise<void> {
    if (this.closePromise) {
      return await this.closePromise;
    }
    if (this.closed) {
      return;
    }
    this.closed = true;

    const pending = (async () => {
      if (this.startPromise) {
        await this.startPromise.catch(() => undefined);
      }
      const toRemove = this.activeSandboxes.splice(0);
      const settled = await Promise.allSettled(toRemove.map((sb) => sb.remove({ force: true })));
      for (const entry of settled) {
        if (entry.status === "rejected") {
          throw entry.reason;
        }
      }
    })();

    this.closePromise = pending;
    await pending;
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class PumiceClient implements AsyncDisposable {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly authToken: string | undefined;
  private readonly fetchFn: FetchLike;

  constructor(options: PumiceClientOptions = {}) {
    this.baseUrl = normalizeBaseUrl(
      options.baseUrl ?? readEnv("PUMICE_HTTP_URL") ?? DEFAULT_BASE_URL,
    );
    const rawToken =
      options.authToken !== undefined
        ? options.authToken.trim()
        : readEnv("PUMICE_HTTP_AUTH_TOKEN");
    this.authToken = rawToken && rawToken.length > 0 ? rawToken : undefined;
    this.timeoutMs = validateTimeoutMs(options.timeoutMs, DEFAULT_TIMEOUT_MS);
    this.fetchFn = options.fetch ?? globalThis.fetch;
    if (typeof this.fetchFn !== "function") {
      throw new Error(
        "globalThis.fetch is unavailable; provide options.fetch or use Node 22+ / Bun",
      );
    }
  }

  close(): void {
    // Stateless HTTP client over fetch; kept for symmetry and resource-management parity.
  }

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }

  private async requestJson<T>(
    method: string,
    path: string,
    options: {
      query?: Record<string, string | number | boolean | undefined>;
      body?: unknown;
      requestOptions?: RequestOptions;
      minTimeoutMs?: number;
    } = {},
  ): Promise<T> {
    const url = new URL(`${this.baseUrl}${path}`);
    if (options.query) {
      for (const [key, val] of Object.entries(options.query)) {
        if (val !== undefined) {
          url.searchParams.set(key, String(val));
        }
      }
    }

    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (this.authToken && this.authToken.length > 0) {
      headers.Authorization = `Bearer ${this.authToken}`;
    }

    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }

    const baseTimeout =
      options.requestOptions?.timeoutMs !== undefined
        ? validateTimeoutMs(options.requestOptions.timeoutMs, this.timeoutMs)
        : Math.max(this.timeoutMs, options.minTimeoutMs ?? 0);

    const userSignal = options.requestOptions?.signal;
    if (userSignal?.aborted) {
      throw new PumiceError(`Request aborted: ${method} ${path}`, {
        code: "CANCELLED",
        httpStatus: 0,
        cause: userSignal.reason,
      });
    }

    const timeoutSignal = AbortSignal.timeout(baseTimeout);
    const signal = userSignal ? AbortSignal.any([userSignal, timeoutSignal]) : timeoutSignal;

    let response: Response;
    let responseText: string;
    try {
      response = await this.fetchFn(url, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        signal,
      });
      responseText = await response.text();
    } catch (err) {
      if (err instanceof PumiceError) {
        throw err;
      }
      if (timeoutSignal.aborted || (err instanceof Error && err.name === "TimeoutError")) {
        throw new PumiceTimeoutError(
          `Request timed out after ${baseTimeout}ms: ${method} ${path}`,
          { code: "DEADLINE_EXCEEDED", httpStatus: 408, cause: err },
        );
      }
      if (userSignal?.aborted || (err instanceof Error && err.name === "AbortError")) {
        throw new PumiceError(`Request aborted: ${method} ${path}`, {
          code: "CANCELLED",
          httpStatus: 0,
          cause: err,
        });
      }
      const detail = err instanceof Error ? err.message : String(err);
      throw new UnavailableError(
        `Failed to reach Pumice HTTP server at ${this.baseUrl}: ${detail}`,
        {
          code: "UNAVAILABLE",
          httpStatus: 503,
          cause: err,
        },
      );
    }

    if (!response.ok) {
      throw parseHttpError(response.status, responseText);
    }

    if (responseText.trim().length === 0) {
      return undefined as T;
    }

    try {
      return JSON.parse(responseText) as T;
    } catch (cause) {
      throw new PumiceError(`Invalid JSON response from Pumice HTTP server (${method} ${path})`, {
        code: "INTERNAL",
        httpStatus: response.status,
        cause,
      });
    }
  }

  // --- Health, OpenAPI, Capabilities ---

  async healthz(options?: RequestOptions): Promise<HealthzResponse> {
    return await this.requestJson<HealthzResponse>("GET", "/v1/healthz", {
      requestOptions: options,
    });
  }

  async openapi(options?: RequestOptions): Promise<Record<string, unknown>> {
    return await this.requestJson<Record<string, unknown>>("GET", "/openapi.json", {
      requestOptions: options,
    });
  }

  async capabilities(options?: RequestOptions): Promise<Capabilities> {
    return await this.requestJson<Capabilities>("GET", "/v1/capabilities", {
      requestOptions: options,
    });
  }

  // --- Sandboxes ---

  async createSandbox(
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

    const resp = await this.requestJson<CreateSandboxResponse>("POST", "/v1/sandboxes", {
      body: payload,
      requestOptions: options,
    });
    return new SandboxHandle(this, resp.sandbox, { bootUs: resp.boot_us ?? 0 });
  }

  async listSandboxes(options: ListSandboxesOptions & RequestOptions = {}): Promise<SandboxInfo[]> {
    const query: Record<string, string | number | boolean | undefined> = {};
    if (options.include_stopped) {
      query.include_stopped = true;
    }
    if (options.parent_checkpoint_id) {
      query.parent_checkpoint_id = options.parent_checkpoint_id;
    }
    if (options.states && options.states.length > 0) {
      query.states = options.states.join(",");
    }
    const resp = await this.requestJson<{ sandboxes: SandboxInfo[] }>("GET", "/v1/sandboxes", {
      query,
      requestOptions: options,
    });
    const sandboxes = resp.sandboxes ?? [];
    return options.labels
      ? sandboxes.filter((sb) => matchesLabels(sb.labels, options.labels))
      : sandboxes;
  }

  async getSandbox(sandboxId: string, options?: RequestOptions): Promise<SandboxInfo> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const resp = await this.requestJson<{ sandbox: SandboxInfo }>(
      "GET",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}`,
      { requestOptions: options },
    );
    return resp.sandbox;
  }

  async removeSandbox(
    sandboxId: string,
    options: { force?: boolean } & RequestOptions = {},
  ): Promise<boolean> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const resp = await this.requestJson<RemoveSandboxResponse>(
      "DELETE",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}`,
      {
        query: options.force ? { force: true } : undefined,
        requestOptions: options,
      },
    );
    return resp.removed;
  }

  async runCommand(
    sandboxId: string,
    request: RunCommandRequest,
    options?: RequestOptions,
  ): Promise<RunCommandResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    if (!Array.isArray(request.argv) || request.argv.length === 0) {
      throw new InvalidArgumentError("argv must not be empty", {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    const payload: Record<string, unknown> = { argv: request.argv };
    if (request.env !== undefined) payload.env = request.env;
    if (request.cwd !== undefined) payload.cwd = request.cwd;
    if (request.timeout_ms !== undefined) {
      payload.timeout_ms = validateNonNegativeInteger(request.timeout_ms, "timeout_ms");
    }

    const minTimeoutMs =
      request.timeout_ms !== undefined && request.timeout_ms > 0 ? request.timeout_ms + 10_000 : 0;

    return await this.requestJson<RunCommandResult>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/run`,
      {
        body: payload,
        requestOptions: options,
        minTimeoutMs,
      },
    );
  }

  async rollbackSandbox(sandboxId: string, options?: RequestOptions): Promise<RollbackResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    return await this.requestJson<RollbackResult>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/rollback`,
      { requestOptions: options },
    );
  }

  async createCheckpoint(
    sandboxId: string,
    request: CreateCheckpointRequest = {},
    options?: RequestOptions,
  ): Promise<CreateCheckpointResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const payload: Record<string, unknown> = {};
    if (request.name !== undefined) payload.name = request.name;
    if (request.labels !== undefined) payload.labels = request.labels;

    return await this.requestJson<CreateCheckpointResult>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoints`,
      {
        body: payload,
        requestOptions: options,
      },
    );
  }

  async updateSandboxNetwork(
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
      return await this.requestJson<UpdateSandboxNetworkResult>(
        "PUT",
        `/v1/sandboxes/${encodeURIComponent(sandboxId)}/network`,
        {
          body: { network: null },
          requestOptions: options,
        },
      );
    }

    const resolved = resolveNetworkConfig(network, options.secret_placeholders);
    if (resolved === undefined) {
      throw new InvalidArgumentError("network or secret_placeholders must be provided", {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    return await this.requestJson<UpdateSandboxNetworkResult>(
      "PUT",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/network`,
      {
        body: { network: resolved },
        requestOptions: options,
      },
    );
  }

  async reloadSecrets(
    sandboxId: string,
    request: ReloadSecretsRequest = {},
    options?: RequestOptions,
  ): Promise<ReloadSecretsResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const payload: Record<string, unknown> = {};
    if (request.secrets !== undefined) {
      payload.secrets = validateSecretsList(request.secrets);
    }
    return await this.requestJson<ReloadSecretsResult>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/reload-secrets`,
      {
        body: payload,
        requestOptions: options,
      },
    );
  }

  async listPtySessions(sandboxId: string, options?: RequestOptions): Promise<PtySessionInfo[]> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const resp = await this.requestJson<{ sessions: PtySessionInfo[] }>(
      "GET",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/pty-sessions`,
      { requestOptions: options },
    );
    return resp.sessions;
  }

  async closePtySession(
    sandboxId: string,
    sessionId: string,
    options: ClosePtySessionOptions = {},
  ): Promise<ClosePtySessionResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    assertNonEmptyIdentifier(sessionId, "session_id");
    if (options.signal !== undefined && (!Number.isInteger(options.signal) || options.signal < 0)) {
      throw new InvalidArgumentError(`signal must be >= 0, got ${options.signal}`, {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    return await this.requestJson<ClosePtySessionResult>(
      "DELETE",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/pty-sessions/${encodeURIComponent(sessionId)}`,
      {
        query:
          options.signal !== undefined && options.signal > 0
            ? { signal: options.signal }
            : undefined,
        requestOptions: {
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
          ...(options.abortSignal ? { signal: options.abortSignal } : {}),
        },
      },
    );
  }

  // --- Checkpoints ---

  async listCheckpoints(
    options: ListCheckpointsOptions & RequestOptions = {},
  ): Promise<CheckpointInfo[]> {
    const query: Record<string, string | undefined> = {};
    if (options.parent_checkpoint_id) {
      query.parent_checkpoint_id = options.parent_checkpoint_id;
    }
    if (options.ancestor_checkpoint_id) {
      query.ancestor_checkpoint_id = options.ancestor_checkpoint_id;
    }
    const resp = await this.requestJson<{ checkpoints: CheckpointInfo[] }>(
      "GET",
      "/v1/checkpoints",
      {
        query,
        requestOptions: options,
      },
    );
    const checkpoints = resp.checkpoints ?? [];
    return options.labels
      ? checkpoints.filter((cp) => matchesLabels(cp.labels, options.labels))
      : checkpoints;
  }

  async checkpointTree(
    options: ListCheckpointsOptions & RequestOptions = {},
  ): Promise<CheckpointNode[]> {
    return buildCheckpointTree(await this.listCheckpoints(options));
  }

  async forkSandbox(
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

    const resp = await this.requestJson<ForkSandboxResult>(
      "POST",
      `/v1/checkpoints/${encodeURIComponent(checkpointId)}/fork`,
      {
        body: payload,
        requestOptions: options,
      },
    );
    return new SandboxHandle(this, resp.sandbox, { forkUs: resp.fork_us });
  }

  async forkBatch(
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
    if (count === 0) {
      return [];
    }

    const { name_prefix = "sibling", timeoutMs, signal, ...forkFields } = options;
    const reqOpts: RequestOptions = {
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(signal ? { signal } : {}),
    };

    const settled = await Promise.allSettled(
      Array.from({ length: count }, (_, idx) =>
        this.forkSandbox(
          checkpointId,
          {
            ...forkFields,
            ...(name_prefix ? { name: `${name_prefix}-${idx}` } : {}),
          },
          reqOpts,
        ),
      ),
    );

    const created: SandboxHandle[] = [];
    let hasError = false;
    let firstError: unknown;
    for (const item of settled) {
      if (item.status === "fulfilled") {
        created.push(item.value);
      } else if (!hasError) {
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

  rolloutPool(checkpointId: string, options: RolloutPoolOptions): RolloutPool {
    return new RolloutPool(this, checkpointId, options);
  }

  async removeCheckpoint(
    checkpointId: string,
    options: RemoveCheckpointOptions & RequestOptions = {},
  ): Promise<RemoveCheckpointResult> {
    assertNonEmptyIdentifier(checkpointId, "checkpoint_id");
    const query: Record<string, boolean | undefined> = {};
    if (options.force) {
      query.force = true;
    }
    if (options.recursive) {
      query.recursive = true;
    }
    return await this.requestJson<RemoveCheckpointResult>(
      "DELETE",
      `/v1/checkpoints/${encodeURIComponent(checkpointId)}`,
      {
        query,
        requestOptions: options,
      },
    );
  }

  // --- Persistent Disks ---

  async listDisks(options?: RequestOptions): Promise<DiskInfo[]> {
    const resp = await this.requestJson<{ disks: DiskInfo[] }>("GET", "/v1/disks", {
      requestOptions: options,
    });
    return resp.disks;
  }

  async createDisk(request: CreateDiskRequest, options?: RequestOptions): Promise<DiskInfo> {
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
    const resp = await this.requestJson<{ disk: DiskInfo }>("POST", "/v1/disks", {
      body: payload,
      requestOptions: options,
    });
    return resp.disk;
  }

  async getDisk(diskId: string, options?: RequestOptions): Promise<DiskInfo> {
    assertNonEmptyIdentifier(diskId, "disk_id");
    const resp = await this.requestJson<{ disk: DiskInfo }>(
      "GET",
      `/v1/disks/${encodeURIComponent(diskId)}`,
      { requestOptions: options },
    );
    return resp.disk;
  }

  async deleteDisk(diskId: string, options?: RequestOptions): Promise<DeleteDiskResult> {
    assertNonEmptyIdentifier(diskId, "disk_id");
    return await this.requestJson<DeleteDiskResult>(
      "DELETE",
      `/v1/disks/${encodeURIComponent(diskId)}`,
      { requestOptions: options },
    );
  }

  async snapshotDisk(
    diskId: string,
    snapshotId: string,
    options?: RequestOptions,
  ): Promise<DiskSnapshotResult> {
    assertNonEmptyIdentifier(diskId, "disk_id");
    assertNonEmptyIdentifier(snapshotId, "snapshot_id");
    const body: SnapshotDiskRequest = { snapshot_id: snapshotId };
    return await this.requestJson<DiskSnapshotResult>(
      "POST",
      `/v1/disks/${encodeURIComponent(diskId)}/snapshot`,
      {
        body,
        requestOptions: options,
      },
    );
  }

  async cloneDisk(
    sourceDiskId: string,
    newDiskId: string,
    options: { source_snapshot_id?: string } & RequestOptions = {},
  ): Promise<DiskCloneResult> {
    assertNonEmptyIdentifier(sourceDiskId, "source_disk_id");
    assertNonEmptyIdentifier(newDiskId, "new_disk_id");
    if (
      options.source_snapshot_id !== undefined &&
      options.source_snapshot_id.trim().length === 0
    ) {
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
    return await this.requestJson<DiskCloneResult>(
      "POST",
      `/v1/disks/${encodeURIComponent(sourceDiskId)}/clone`,
      {
        body,
        requestOptions: options,
      },
    );
  }

  async rollbackDisk(
    diskId: string,
    snapshotId: string,
    options?: RequestOptions,
  ): Promise<DiskRollbackResult> {
    assertNonEmptyIdentifier(diskId, "disk_id");
    assertNonEmptyIdentifier(snapshotId, "snapshot_id");
    const body: RollbackDiskRequest = { snapshot_id: snapshotId };
    return await this.requestJson<DiskRollbackResult>(
      "POST",
      `/v1/disks/${encodeURIComponent(diskId)}/rollback`,
      {
        body,
        requestOptions: options,
      },
    );
  }

  // --- Workspaces ---

  async listWorkspaceBranches(options?: RequestOptions): Promise<WorkspaceBranchInfo[]> {
    const resp = await this.requestJson<{ branches: WorkspaceBranchInfo[] }>(
      "GET",
      "/v1/workspaces/branches",
      { requestOptions: options },
    );
    return resp.branches;
  }

  async snapshotWorkspace(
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

    return await this.requestJson<WorkspaceSnapshotResult>("POST", "/v1/workspaces/snapshot", {
      body: payload,
      requestOptions: options,
    });
  }

  async forkWorkspaceBranch(
    sourceBranch: string,
    newBranch: string,
    options?: RequestOptions,
  ): Promise<WorkspaceBranchInfo> {
    assertNonEmptyIdentifier(sourceBranch, "source_branch");
    assertNonEmptyIdentifier(newBranch, "new_branch");
    const resp = await this.requestJson<{ branch: WorkspaceBranchInfo }>(
      "POST",
      "/v1/workspaces/fork",
      {
        body: { source_branch: sourceBranch, new_branch: newBranch },
        requestOptions: options,
      },
    );
    return resp.branch;
  }

  async deleteWorkspaceBranch(
    branch: string,
    options?: RequestOptions,
  ): Promise<DeleteWorkspaceBranchResult> {
    assertNonEmptyIdentifier(branch, "branch");
    return await this.requestJson<DeleteWorkspaceBranchResult>(
      "DELETE",
      `/v1/workspaces/branches/${encodeURIComponent(branch)}`,
      { requestOptions: options },
    );
  }

  async diffWorkspace(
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

    return await this.requestJson<WorkspaceDiffResult>("POST", "/v1/workspaces/diff", {
      body: payload,
      requestOptions: options,
    });
  }

  async syncWorkspaceToSandbox(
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

    return await this.requestJson<WorkspaceSyncToResult>("POST", "/v1/workspaces/sync-to", {
      body: payload,
      requestOptions: options,
    });
  }

  async syncWorkspaceFromSandbox(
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

    return await this.requestJson<WorkspaceSyncFromResult>("POST", "/v1/workspaces/sync-from", {
      body: payload,
      requestOptions: options,
    });
  }

  async mergeBackWorkspace(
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

    return await this.requestJson<WorkspaceMergeBackResult>("POST", "/v1/workspaces/merge-back", {
      body: payload,
      requestOptions: options,
    });
  }
}

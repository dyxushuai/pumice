import type { ClosePtySessionOptions, PumiceClient } from "./client.js";
import { InvalidArgumentError, SandboxNotFoundError } from "./errors.js";
import type { RequestOptions } from "./http.js";
import {
  type ClosePtySessionResult,
  type CopyArchiveFormat,
  CopyFormat,
  type CopyToSandboxResult,
  type CreateCheckpointRequest,
  type CreateCheckpointResult,
  type NetworkConfig,
  type PtySessionInfo,
  type ReloadSecretsRequest,
  type ReloadSecretsResult,
  type RollbackResult,
  type RunCommandRequest,
  type RunCommandResult,
  type RunStreamEvent,
  type SandboxDiskInfo,
  type SandboxInfo,
  type SandboxNetworkInfo,
  type SandboxWorkspaceInfo,
  type SecretPlaceholderConfig,
  type UpdateSandboxNetworkResult,
  type WorkspaceSyncFromResult,
  type WorkspaceSyncToResult,
} from "./types.js";
import { validateCopyArchiveFormat, validateSandboxEnv } from "./validation.js";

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

  private validateEnv(env: Record<string, string> | undefined): void {
    const secretNames = new Set<string>(this.info.network?.secret_names ?? []);
    for (const key of Object.keys(this.info.network?.secret_placeholders ?? {})) {
      secretNames.add(key);
    }
    validateSandboxEnv(env, {
      hasNetwork: this.info.network?.enabled === true,
      secretNames: Array.from(secretNames),
    });
  }

  async refresh(options?: RequestOptions): Promise<SandboxInfo> {
    this.info = await this.client.getSandbox(this.id, options);
    return this.info;
  }

  async run(
    argv: string[],
    options: Omit<RunCommandRequest, "argv"> & RequestOptions = {},
  ): Promise<RunCommandResult> {
    this.validateEnv(options.env);
    const { timeoutMs, signal, ...runFields } = options;
    return await this.client.runCommand(
      this.id,
      { argv, ...runFields },
      { ...(timeoutMs !== undefined ? { timeoutMs } : {}), ...(signal ? { signal } : {}) },
    );
  }

  async *runStream(
    argv: string[],
    options: Omit<RunCommandRequest, "argv"> & RequestOptions = {},
  ): AsyncGenerator<RunStreamEvent> {
    this.validateEnv(options.env);
    const { timeoutMs, signal, ...runFields } = options;
    yield* this.client.runCommandStream(
      this.id,
      { argv, ...runFields },
      { ...(timeoutMs !== undefined ? { timeoutMs } : {}), ...(signal ? { signal } : {}) },
    );
  }

  async copyInBytes(
    data: Uint8Array | string,
    guestPath: string,
    options: { mode?: number } & RequestOptions = {},
  ): Promise<CopyToSandboxResult> {
    return await this.client.copyToSandbox(this.id, guestPath, data, {
      ...options,
      format: CopyFormat.SINGLE_FILE,
    });
  }

  async copyOutBytes(guestPath: string, options?: RequestOptions): Promise<Uint8Array> {
    const res = await this.client.copyFromSandbox(this.id, guestPath, {
      ...options,
      format: CopyFormat.SINGLE_FILE,
    });
    return res.data;
  }

  async copyInArchive(
    data: Uint8Array,
    guestPath: string,
    format: CopyArchiveFormat = CopyFormat.TAR_GZ,
    options?: RequestOptions,
  ): Promise<CopyToSandboxResult> {
    if (!(data instanceof Uint8Array)) {
      throw new InvalidArgumentError("archive data must be a Uint8Array", {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    const validFormat = validateCopyArchiveFormat(format);
    return await this.client.copyToSandbox(this.id, guestPath, data, {
      ...options,
      format: validFormat,
    });
  }

  async copyOutArchive(
    guestPath: string,
    format: CopyArchiveFormat = CopyFormat.TAR_GZ,
    options?: RequestOptions,
  ): Promise<Uint8Array> {
    const validFormat = validateCopyArchiveFormat(format);
    const res = await this.client.copyFromSandbox(this.id, guestPath, {
      ...options,
      format: validFormat,
    });
    return res.data;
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

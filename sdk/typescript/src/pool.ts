import type { PumiceClient } from "./client.js";
import { InvalidArgumentError } from "./errors.js";
import type { RequestOptions } from "./http.js";
import type { SandboxHandle } from "./sandbox.js";
import type { ForkBatchOptions, RolloutPoolOptions } from "./types.js";
import { assertNonEmptyIdentifier } from "./validation.js";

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

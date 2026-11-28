/**
 * Coding-agent lifecycle, hot-reload, and rollout pool example using `@pumice/sdk`
 * over `pumiced`'s opt-in loopback HTTP / OpenAPI 3.1 gateway.
 *
 * Demonstrates:
 * 1. Verifying `/v1/healthz` and `/openapi.json` on `pumiced --http-addr ... --http-auth-token ...`
 *    and inspecting daemon capabilities with `PumiceClient`.
 * 2. Forking a `SandboxHandle` from a warm `C0` checkpoint (`/v1/checkpoints/{id}/fork`) with
 *    default-deny egress (`deny_connect: true`) and zero-trust secret placeholders.
 * 3. Live network policy hot-reload (`updateNetwork`), secret vault hot-reload (`reloadSecrets`),
 *    and `<1 ms` in-place VMM rollback (`rollback`) without restarting the microVM.
 * 4. Parallel candidate execution across warm sibling sandboxes using `RolloutPool`.
 *
 * Prerequisites:
 *   pumiced --http-addr 127.0.0.1:8080 --http-auth-token dev-secret-token
 *
 * Usage:
 *   PUMICE_HTTP_AUTH_TOKEN=dev-secret-token \
 *     node examples/http_gateway_agent.ts --checkpoint <C0_ID> [--url http://127.0.0.1:8080]
 */

import { parseArgs } from "node:util";
import {
  PumiceClient,
  PumiceError,
  RolloutPool,
  type SandboxHandle,
} from "@pumice/sdk";

interface CliOptions {
  baseUrl: string;
  authToken: string;
  checkpointId: string;
  poolSize: number;
  tasks: number;
}

function parseCliArgs(): CliOptions {
  const { values } = parseArgs({
    options: {
      url: { type: "string" },
      token: { type: "string" },
      checkpoint: { type: "string" },
      "pool-size": { type: "string" },
      tasks: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
    strict: true,
  });

  if (values.help) {
    console.log(
      [
        "Usage: node examples/http_gateway_agent.ts --checkpoint <C0_ID> [options]",
        "",
        "Options:",
        "  --url <http-url>        pumiced HTTP gateway base URL (env: PUMICE_HTTP_URL, default: http://127.0.0.1:8080)",
        "  --token <bearer-token>  Bearer token matching pumiced --http-auth-token (env: PUMICE_HTTP_AUTH_TOKEN)",
        "  --checkpoint <cp-id>    Warm C0 checkpoint ID (env: PUMICE_CHECKPOINT)",
        "  --pool-size <n>         Sibling sandboxes in RolloutPool (default: 2)",
        "  --tasks <n>             Candidate rollout tasks to run (default: 4)",
      ].join("\n"),
    );
    process.exit(0);
  }

  const rawAddr =
    values.url ??
    process.env.PUMICE_HTTP_URL ??
    process.env.PUMICE_HTTP_ADDR ??
    "http://127.0.0.1:8080";
  const baseUrl = (
    rawAddr.startsWith("http://") || rawAddr.startsWith("https://")
      ? rawAddr
      : `http://${rawAddr}`
  ).replace(/\/+$/, "");
  const authToken = values.token ?? process.env.PUMICE_HTTP_AUTH_TOKEN ?? "";
  const checkpointId = values.checkpoint ?? process.env.PUMICE_CHECKPOINT ?? "";
  const poolSize = Number.parseInt(values["pool-size"] ?? "2", 10);
  const tasks = Number.parseInt(values.tasks ?? "4", 10);

  if (!checkpointId) {
    throw new Error(
      "Missing --checkpoint <C0_ID> (or PUMICE_CHECKPOINT environment variable).",
    );
  }
  if (!Number.isInteger(poolSize) || poolSize <= 0) {
    throw new Error(`--pool-size must be a positive integer, got ${values["pool-size"]}`);
  }
  if (!Number.isInteger(tasks) || tasks <= 0) {
    throw new Error(`--tasks must be a positive integer, got ${values.tasks}`);
  }

  return { baseUrl, authToken, checkpointId, poolSize, tasks };
}

async function probeGatewayMetadata(
  baseUrl: string,
  authToken: string,
): Promise<void> {
  const headers: Record<string, string> = {};
  if (authToken) {
    headers.authorization = `Bearer ${authToken}`;
  }

  // `/v1/healthz` and `/openapi.json` are served directly by `pumiced --http-addr`.
  const healthRes = await fetch(`${baseUrl}/v1/healthz`, { headers });
  if (!healthRes.ok) {
    throw new Error(`GET /v1/healthz failed with HTTP ${healthRes.status}`);
  }
  const healthBody = (await healthRes.json()) as { status?: string };

  const specRes = await fetch(`${baseUrl}/openapi.json`, { headers });
  if (!specRes.ok) {
    throw new Error(`GET /openapi.json failed with HTTP ${specRes.status}`);
  }
  const spec = (await specRes.json()) as {
    openapi?: string;
    paths?: Record<string, unknown>;
  };
  const routeCount = spec.paths ? Object.keys(spec.paths).length : 0;
  console.log(
    `Gateway healthy (${healthBody.status ?? "ok"}), OpenAPI ${spec.openapi ?? "3.1.0"} routes=${routeCount}`,
  );
}

async function runSingleAgentLifecycle(
  client: PumiceClient,
  checkpointId: string,
): Promise<void> {
  // POST /v1/checkpoints/{id}/fork -> returns a SandboxHandle backed by `/v1/sandboxes/{id}/*`.
  const sb: SandboxHandle = await client.fork(checkpointId, {
    name: "ts-http-agent",
    labels: { sdk: "typescript", track: "http-gateway" },
    network: {
      enabled: true,
      allowed_hosts: ["api.openai.com:443"],
      deny_connect: true,
      upstream_tls_mode: "PROXY_UPSTREAM_TLS_MODE_ALL_ALLOWLISTED",
      secrets: [
        {
          name: "OPENAI_API_KEY",
          allowed_hosts: ["api.openai.com"],
          host_env_var: "HOST_OPENAI_KEY",
        },
      ],
    },
  });

  try {
    console.log(
      `Forked sandbox ${sb.id} (epoch=${sb.info.epoch_id}, deny_connect=${Boolean(sb.info.network?.deny_connect)})`,
    );

    const exec1 = await sb.run([
      "/bin/sh",
      "-c",
      "echo 'step-1' > /tmp/agent-state.txt && cat /tmp/agent-state.txt",
    ]);
    console.log(
      `Initial run exit=${exec1.exit_code} duration=${exec1.duration_ms}ms stdout=${exec1.stdout.trim()}`,
    );

    // Hot-reload egress allowlist & CONNECT policy without restarting the microVM.
    const updatedNet = await sb.updateNetwork({
      enabled: true,
      allowed_hosts: ["api.openai.com:443", "api.anthropic.com:443"],
      deny_connect: false,
      upstream_tls_mode: "PROXY_UPSTREAM_TLS_MODE_ALL_ALLOWLISTED",
    });
    console.log(
      `Hot-reloaded network: allowed_hosts=[${(updatedNet.allowed_hosts ?? []).join(", ")}], deny_connect=${updatedNet.deny_connect}`,
    );

    // Hot-reload host-side secret placeholder bindings (requires `/v1/sandboxes/{id}/secrets/reload`).
    const reloaded = await sb.reloadSecrets([
      {
        name: "OPENAI_API_KEY",
        allowed_hosts: ["api.openai.com"],
        host_env_var: "HOST_OPENAI_KEY",
      },
      {
        name: "ANTHROPIC_API_KEY",
        allowed_hosts: ["api.anthropic.com"],
        host_env_var: "HOST_ANTHROPIC_KEY",
      },
    ]);
    console.log(
      `Hot-reloaded secrets (${reloaded.secret_names.join(", ")})`,
    );

    // Sub-millisecond in-place VMM rollback (`POST /v1/sandboxes/{id}/rollback`).
    const rb = await sb.rollback();
    console.log(
      `Rolled back sandbox ${sb.id}: epoch=${rb.epoch_id}, rollback_us=${rb.rollback_us}, dirty_pages=${rb.dirty_pages_discarded}`,
    );

    const verifyClean = await sb.run([
      "/bin/sh",
      "-c",
      "test ! -e /tmp/agent-state.txt && echo clean-after-rollback",
    ]);
    console.log(
      `Post-rollback check exit=${verifyClean.exit_code} stdout=${verifyClean.stdout.trim()}`,
    );
  } finally {
    await sb.remove({ force: true });
  }
}

async function runPoolRollouts(
  client: PumiceClient,
  opts: CliOptions,
): Promise<void> {
  const pool = new RolloutPool(client, opts.checkpointId, {
    size: opts.poolSize,
    name_prefix: "ts-pool",
  });

  await pool.start();
  try {
    const taskIds = Array.from({ length: opts.tasks }, (_, idx) => idx);
    const results = await pool.map(
      taskIds,
      async (sb: SandboxHandle, taskId: number) => {
        const res = await sb.run([
          "/bin/sh",
          "-c",
          `test ! -e /tmp/cand.txt && echo "cand-${taskId}" > /tmp/cand.txt && cat /tmp/cand.txt`,
        ]);
        if (res.exit_code !== 0) {
          throw new Error(
            `Candidate ${taskId} failed with exit=${res.exit_code}: ${res.stderr}`,
          );
        }
        return { taskId, output: res.stdout.trim(), durationMs: res.duration_ms };
      },
      { rollbackBetween: true },
    );

    console.log(
      `RolloutPool evaluated ${results.length} tasks across ${opts.poolSize} siblings:`,
    );
    for (const item of results) {
      console.log(
        `  task ${item.taskId}: output=${item.output} (${item.durationMs}ms)`,
      );
    }
  } finally {
    await pool.close();
  }
}

async function main(): Promise<void> {
  const opts = parseCliArgs();
  await probeGatewayMetadata(opts.baseUrl, opts.authToken);

  const client = new PumiceClient({
    baseUrl: opts.baseUrl,
    authToken: opts.authToken || undefined,
  });

  const caps = await client.capabilities();
  console.log(
    `Connected to pumiced ${caps.daemon_version} (arch=${caps.host_arch}, kvm=${caps.kvm_available})`,
  );

  // List active sandboxes via GET /v1/sandboxes before launching new work.
  const existing = await client.listSandboxes();
  console.log(`Active sandboxes before run: ${existing.length}`);

  await runSingleAgentLifecycle(client, opts.checkpointId);
  await runPoolRollouts(client, opts);
}

main().catch((err: unknown) => {
  if (err instanceof PumiceError) {
    console.error(
      `PumiceError [${err.code ?? err.status ?? "unknown"}]: ${err.message}`,
    );
  } else if (err instanceof Error) {
    console.error(`Error: ${err.message}`);
  } else {
    console.error("Unknown error:", err);
  }
  process.exitCode = 1;
});

# `@pumice-sh/sdk`

Zero-dependency TypeScript ESM SDK for the Pumice microVM fork/rollback REST API (`pumiced`), targeting Node 22+ and Bun using native `fetch`.

## Installation

```bash
npm install @pumice-sh/sdk
```

From a local checkout:

```bash
cd sdk/typescript
npm ci
npm run build
```

## Quick Start

```ts
import { PumiceClient, isRunSuccess } from "@pumice-sh/sdk";

// Defaults to PUMICE_HTTP_URL (or http://127.0.0.1:8080) and PUMICE_HTTP_AUTH_TOKEN.
const client = new PumiceClient({
  baseUrl: "http://127.0.0.1:8080",
  authToken: process.env.PUMICE_HTTP_AUTH_TOKEN,
});

// Fork + automatic cleanup via Symbol.asyncDispose (`await using`)
{
  await using sb = await client.forkSandbox("cp-...", { name: "worker-1" });
  const res = await sb.run(["/bin/sh", "-c", "echo hello > /tmp/x && cat /tmp/x"]);
  if (!isRunSuccess(res)) {
    throw new Error(res.stderr || res.error_message);
  }
  await sb.rollback(); // Sub-millisecond in-place VMM memory rollback
}
```

## Concurrent Rollout Pool

```ts
import { PumiceClient } from "@pumice-sh/sdk";

const client = new PumiceClient();
await using pool = client.rolloutPool("cp-...", { size: 8 });

const results = await pool.map(patches, async (sb, patch) => {
  const res = await sb.run(["/bin/sh", "-c", "pytest -q"], {
    env: { PATCH_ID: patch.id },
  });
  return res.exit_code === 0;
});
```

## Zero-Trust Secret Placeholders & Hot-Reload

Real host credentials are never sent to the guest or accepted inline (`secret_value` and `KEY=VAL` strings in `host_env_var` are rejected client-side):

```ts
import { PumiceClient } from "@pumice-sh/sdk";

const client = new PumiceClient();
await using sb = await client.createSandbox({
  network: {
    enabled: true,
    allowed_hosts: ["api.openai.com:443"],
  },
  secret_placeholders: [
    {
      name: "OPENAI_API_KEY",
      allowed_hosts: ["api.openai.com"],
      host_env_var: "HOST_OPENAI_KEY",
    },
  ],
});

await sb.updateNetwork({
  enabled: true,
  allowed_hosts: ["api.openai.com:443", "api.anthropic.com:443"],
});
await sb.reloadSecrets();
```

## Multi-Host Fleet (`FleetClient`)

Connect to a [`pumice-hub`](../../docs/fleet-self-hosted.md) control plane (defaults to `PUMICE_HUB_URL` or `http://127.0.0.1:8444` and `PUMICE_HUB_TOKEN`) to schedule leases across hosts and operate them via direct or reverse-proxied data paths:

```ts
import { FleetClient } from "@pumice-sh/sdk";

await using fleet = new FleetClient();
const status = await fleet.status();
console.log(`${status.ready_hosts}/${status.total_hosts} hosts ready`);

await using lease = await fleet.createLease({
  arch: "x86_64",
  repo: "org/repo",
  access_mode: "HYBRID",
});

// Uses direct lease token when reachable, or hub reverse proxy automatically
const res = await lease.run({ argv: ["/bin/sh", "-c", "cargo test --locked"] });
await lease.rollback();
```

## Development & Tests

```bash
cd sdk/typescript
npm run format:check
npm run lint
npm run typecheck
npm run build
npm test
```

To run the live KVM HTTP integration test against a running `pumiced` HTTP listener:

```bash
PUMICE_LIVE_HTTP_URL=http://127.0.0.1:8080 \
PUMICE_LIVE_CHECKPOINT=cp-... \
  npm test
```

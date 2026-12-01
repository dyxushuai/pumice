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

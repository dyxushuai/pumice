# Pumice Agent & SDK Examples

Runnable end-to-end examples covering RL rollout pools, SWE-bench candidate patch evaluation, CAS workspace branching with zero-trust egress/secrets, and the opt-in HTTP/OpenAPI 3.1 gateway TypeScript SDK.

## Prerequisites

1. **Running `pumiced` daemon** (`pumice daemon start`, or `pumiced --http-addr 127.0.0.1:8080 --http-auth-token <token>` for the HTTP/TypeScript example, and `--metrics-addr 127.0.0.1:9100` for Prometheus summaries).
2. **Warm `C0` checkpoint ID** (for example, `pumice image import alpine:3.21 --warm`, then `pumice checkpoint ls`).
3. **Python examples (`pumice-py`)**: Python `>= 3.11` with `sdk/python` dependencies installed (or `PYTHONPATH=sdk/python/src` inside the `sdk/python/.venv` environment). See [sdk/python/README.md](../sdk/python/README.md).
4. **TypeScript example (`@pumice/sdk`)**: Node.js `>= 22.0.0` with `sdk/typescript` (`@pumice/sdk`) built and linked/installed.

## Index

| Example | SDK / Transport | What It Demonstrates |
| --- | --- | --- |
| [`rl_rollout_pool.py`](rl_rollout_pool.py) | `pumice-py` (UDS gRPC) | `RolloutPool` parallel sibling evaluation, `<1 ms` in-place rollback, multi-level `C0 -> C1` checkpoint trees, and recursive cleanup |
| [`coding_agent_workspace.py`](coding_agent_workspace.py) | `pumice-py` (UDS gRPC) | `pumice-cas` snapshot/branch, default-deny egress + secret placeholder injection (optional `--enable-mitm` & `--disk-id`), structured diff, and drift-checked Git merge-back |
| [`swe_bench_eval_loop.py`](swe_bench_eval_loop.py) | `pumice-py` (UDS gRPC + optional `/metrics`) | Parallel SWE-bench-style candidate patch evaluation with `RolloutPool`, per-candidate CAS branches (`workspace_snapshot`/`branch`/`push`/`pull`/`diff`), `<1 ms` rollback, and optional Prometheus `/metrics` delta |
| [`http_gateway_agent.ts`](http_gateway_agent.ts) | `@pumice/sdk` (HTTP/OpenAPI 3.1) | `/v1/healthz` & `/openapi.json` discovery, `/v1/checkpoints/{id}/fork`, `SandboxHandle` `updateNetwork` / `reloadSecrets` / `rollback`, and `RolloutPool` over `pumiced --http-addr` |

## Running the Examples

### 1. RL Rollout Pool (`rl_rollout_pool.py`)

```bash
python examples/rl_rollout_pool.py --checkpoint <C0_ID> --pool-size 4 --tasks 12
```

### 2. Coding-Agent CAS Workspace & Zero-Trust Proxy (`coding_agent_workspace.py`)

```bash
HOST_OPENAI_KEY=sk-demo python examples/coding_agent_workspace.py \
  --checkpoint <C0_ID> \
  --repo /path/to/git/repo \
  --enable-mitm
```

### 3. SWE-Bench Candidate Patch Evaluation Loop (`swe_bench_eval_loop.py`)

Runs out-of-the-box with a self-contained demo repository and 4 candidate patches, or against a real `--repo` with `--patch` / `--patches-dir`:

```bash
# Self-contained demo repository + optional Prometheus /metrics summary
python examples/swe_bench_eval_loop.py \
  --checkpoint <C0_ID> \
  --pool-size 4 \
  --metrics-addr 127.0.0.1:9100

# Real repository + patch files
python examples/swe_bench_eval_loop.py \
  --checkpoint <C0_ID> \
  --repo /path/to/repo \
  --patches-dir ./patches \
  --test-cmd "pytest -q"
```

### 4. HTTP/OpenAPI Gateway TypeScript Agent (`http_gateway_agent.ts`)

Start `pumiced` with the opt-in loopback HTTP gateway enabled:

```bash
pumiced --http-addr 127.0.0.1:8080 --http-auth-token dev-secret-token
```

Build and link `@pumice/sdk` from `sdk/typescript`, then run the example with Node 22+ native TypeScript support (or `tsx`):

```bash
cd sdk/typescript && npm ci && npm run build && cd ../..
npm install --no-save ./sdk/typescript
PUMICE_HTTP_AUTH_TOKEN=dev-secret-token \
  node examples/http_gateway_agent.ts \
  --url http://127.0.0.1:8080 \
  --checkpoint <C0_ID> \
  --pool-size 2 \
  --tasks 4
```

See [PUMICE.md](../PUMICE.md) for the full architecture overview, CLI reference, MCP tools, and gateway endpoints.

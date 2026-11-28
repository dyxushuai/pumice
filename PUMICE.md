# Pumice

Pumice is a Linux/KVM microVM fork and sub-millisecond in-place rollback engine built for RL rollouts, coding-agent evals (e.g., SWE-bench), tree-search, and self-hosted agent sandboxes.

## Positioning & Architecture (`ADR-0001`..`ADR-0004`)

Pumice separates runtime execution (**Layer A**) from agent-platform extensions (**Layer B**) so platform capabilities never compromise microVM fork/rollback latency or security invariants:

- **Layer A — Base Engine (`ADR-0001`, `ADR-0002`, `ADR-0003`)**:
  - Customized Firecracker VMM running under Firecracker's default production musl seccomp policy (`--no-seccomp` forbidden).
  - Offline OCI import (`pumice image import`, `ADR-0002`): flattens OCI/Docker images into 2 MiB-aligned read-only DAX `ext4` (or `EROFS`) images with static musl `pumice-agent` as PID 1 and baked `ENV`/`PATH`/`WORKDIR`. Zero runtime OCI (`containerd`/`runc`/OverlayFS) in the guest.
  - Read-only DAX rootfs + in-guest `tmpfs` (`huge=always`) writable overlay (`ADR-0003`): native in-guest filesystem speed with zero guest FUSE.
  - Warm `C0` (`MAP_PRIVATE`) shared-memory baseline checkpoints, `SpareVmmPool` pre-warmed VMMs, `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` + coalesced `process_madvise(MADV_DONTNEED)` in-place rollback (`PUT /vm/rollback`), and reconnect-free `VirtioConsole` (`epoch_id` isolation).
- **Layer B — Host-Side Platform Extensions (`ADR-0001`, `ADR-0003`, `ADR-0004`)**:
  - **`pumiced` control plane**: Local Unix domain socket gRPC API (`pumice.v1.SandboxService`) managing sandbox lifecycles, multi-level checkpoint trees (`C0 -> C1 -> C2`), and `pumice-proxy` / `pumice-cas` coordination.
  - **Zero-root proxy tunnel & zero-trust secret injection (`ADR-0004`)**: Guest outbound proxy traffic (`127.0.0.1:3128`) multiplexes over `VirtioConsole` Port 1 (`NetOpen`/`NetOpenAck`/`NetData`/`NetClose`) to host-side `pumice-proxy`. Requires zero `root`/`CAP_NET_ADMIN` or TAP/`virtio-net` devices. Real credentials stay on the host (`host_env_var` / `host_file_path`) and only opaque placeholders enter the guest.
  - **Host-side workspace CAS (`pumice-cas`, `ADR-0003`)**: Content-addressed snapshots, `O(1)` branch forks, structured diffs / unified patches, incremental delta sync to/from sandboxes, and drift-checked Git merge-back.
  - **Developer surfaces**: `pumice` CLI, `pumice mcp` stdio JSON-RPC 2.0 server, and `pumice-py` sync/async Python SDK.

```text
  Host Control Plane (Layer B)                    MicroVM Guest (Layer A, default seccomp)
  +-----------------------------------+           +--------------------------------------+
  | pumice CLI / pumice mcp / pumice-py           |                                      |
  |              | UDS gRPC           |           |  pumice-agent (PID 1, static musl)   |
  |              v                    |           |   - Port 0: exec / copy / rollback   |
  |           pumiced ----------------+-VirtioCon-+-> - Port 1: 127.0.0.1:3128 proxy mux |
  |        /           \              |           |   - RO DAX rootfs (ext4 / EROFS)     |
  |  pumice-proxy   pumice-cas        |           |   - tmpfs (huge=always) overlay      |
  |  (egress +      (branches, diff,  |           +--------------------------------------+
  |   secrets)       delta sync, git) |
  +-----------------------------------+
```

## Quiet-Host `/dev/kvm` Baseline (`46bf82964`)

Measured live on `/dev/kvm` under default production musl seccomp (`loadavg 0.20–0.35`, Linux `6.18.65`; see `docs/plans/2026-11-28-pumice-v02-roadmap.md` Section 1):

| Gate | Target | `ext4` (70 MiB) | `erofs` (28 MiB) |
| --- | --- | --- | --- |
| 1a. Ping RTT p50 | `< 50 µs` | `20.6 µs` PASS | `19.0 µs` PASS |
| 1b. Minimal exec p50 | `< 2.0 ms` | `0.977 ms` PASS | `0.985 ms` PASS |
| 2. Fork-to-first-exec p50 | `< 5.0 ms` | `5.538 ms` FAIL (fork `1.701 ms`) | `5.544 ms` FAIL (fork `1.655 ms`) |
| 3 (1 MiB) VMM rollback p50 | `< 1000 µs` | `715.0 µs` PASS | `675.0 µs` PASS |
| 3 (16 MiB) VMM rollback p50 | `< 1000 µs` | `997.0 µs` PASS | `977.0 µs` PASS |
| 3 (40 MiB) VMM rollback p50 | `< 1000 µs` | `1035.0 µs` FAIL | `1173.0 µs` FAIL |
| 4. Idle host CPU | `< 0.10%` | `0.0619%` PASS | `0.0791%` PASS |
| 5. 16-sibling RSS / PSS | `PSS << RSS` | `44.9 / 9.1 MiB (0.20x)` PASS | `33.8 / 7.7 MiB (0.23x)` PASS |
| 6. `pumice mcp` stdio | `0 non-JSON, 10 steps` | `13 lines / 0 / 10 ok` PASS | `13 lines / 0 / 10 ok` PASS |

*(Note: `Fork-to-first-exec` and `40 MiB` rollback p50 sit slightly over the 5 ms / 1 ms targets even on an idle host at `46bf82964` and are targeted for recovery in Wave 1 via `pumiced` P-core affinity and hot-path profiling.)*

## Quickstarts

### 1. CLI

```bash
# Check host KVM, assets, and daemon health
pumice doctor

# Start local daemon and import an OCI image + warm C0 baseline
pumice daemon start
pumice image import alpine:3.21 --warm

# Fork, run, roll back in place (<1 ms), and inspect multi-level checkpoints
pumice sandbox fork <checkpoint-id> --name worker-1
pumice sandbox run <sandbox-id> -- /bin/sh -c "echo dirty > /tmp/x"
pumice sandbox rollback <sandbox-id>
pumice checkpoint ls --tree
pumice checkpoint rm <checkpoint-id> --recursive

# Host-side CAS workspace + zero-trust secret placeholder + egress allowlist
pumice workspace snapshot ./my-repo --branch main --git
pumice workspace fork main agent-fix
pumice sandbox fork <checkpoint-id> \
  --allow-host api.openai.com:443 \
  --secret OPENAI_API_KEY=env:HOST_OPENAI_KEY@api.openai.com \
  --workspace-branch agent-fix --workspace-mount /workspace
pumice workspace pull <sandbox-id> --branch agent-fix --message "agent edits"
pumice workspace diff main agent-fix --patch
pumice workspace merge-back --base main --target agent-fix --host-dir ./my-repo \
  --git-mode new-branch --git-branch pumice/agent-fix
```

### 2. MCP Server (`pumice mcp`)

`pumice mcp` speaks newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` with strict stdout hygiene (zero non-JSON bytes on stdout; diagnostics go to `stderr`) and 64 KiB output bounding (`DEFAULT_MAX_OUTPUT_BYTES`) on command streams and workspace patches.

Exposed tools:
- **Sandboxes**: `sandbox_capabilities`, `sandbox_create`, `sandbox_list`, `sandbox_get`, `sandbox_run`, `sandbox_copy_to`, `sandbox_copy_from`, `sandbox_remove`, `sandbox_fork`, `sandbox_rollback` (`sandbox_create` and `sandbox_fork` accept optional `network` and `workspace` objects).
- **Checkpoints**: `checkpoint_create`, `checkpoint_list` (filters: `sandbox_id`, `parent_checkpoint_id`, `ancestor_checkpoint_id`, `labels`, plus `tree: true`), `checkpoint_remove` (`force`, `recursive`).
- **Workspaces**: `workspace_snapshot`, `workspace_branches`, `workspace_fork`, `workspace_remove`, `workspace_diff`, `workspace_push`, `workspace_pull`, `workspace_merge_back`.

### 3. Python SDK (`pumice-py`)

Install editable into a virtualenv:

```bash
cd sdk/python && uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
```

See runnable end-to-end scripts under `examples/`:
- [`examples/rl_rollout_pool.py`](examples/rl_rollout_pool.py) — parallel sibling `RolloutPool` with `<1 ms` in-place rollbacks and multi-level `C0 -> C1` checkpoint trees.
- [`examples/coding_agent_workspace.py`](examples/coding_agent_workspace.py) — host-side CAS workspace branching, zero-trust secret placeholders, egress allowlisting, diffing, and drift-checked Git merge-back.

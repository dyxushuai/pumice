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
  - **`pumiced` control plane**: Local Unix domain socket gRPC API (`pumice.v1.SandboxService`) plus an opt-in loopback HTTP/OpenAPI 3.1 gateway (`--http-addr`, `--http-auth-token`, `/openapi.json`, `/v1/healthz`, `/v1/*`) managing sandbox lifecycles, multi-level checkpoint trees (`C0 -> C1 -> C2`), runtime policy/secret hot-reload (`UpdateSandboxNetwork`, `ReloadSecrets`), cgroup v2 resource governance (`src/pumice-daemon/src/cgroup.rs`), opt-in loopback Prometheus `/metrics` (`--metrics-addr`), and `pumice-proxy` / `pumice-cas` coordination.
  - **Zero-root proxy tunnel & zero-trust secret injection (`ADR-0004`)**: Guest outbound proxy traffic (`127.0.0.1:3128`) multiplexes over `VirtioConsole` Port 1 (`NetOpen`/`NetOpenAck`/`NetData`/`NetClose`) to host-side `pumice-proxy`. Requires zero `root`/`CAP_NET_ADMIN` or TAP/`virtio-net` devices. Real credentials stay on the host (`host_env_var` / `host_file_path`) and only opaque placeholders enter the guest. Supports HTTPS upstream TLS (`ProxyUpstreamTlsMode`: `ALL_ALLOWLISTED` / `MATCHED_HOSTS`), opt-in TLS MITM inspection (`enable_mitm` + ephemeral guest CA cert), fail-closed rejection of compressed responses on secret-bound requests, and live allowlist/secret hot-reload without restarting running sandboxes.
  - **Host-side workspace CAS (`pumice-cas`, `ADR-0003`)**: Content-addressed snapshots, `O(1)` branch forks, structured diffs / unified patches, incremental delta sync to/from sandboxes, and drift-checked Git merge-back.
  - **Persistent CoW workspace disks (`pumice-disk`)**: Optional sparse `ext4` `virtio-blk` disk tier for multi-GB caches (`target/`, `node_modules/`) with host-side `FICLONE` reflink (or sparse-copy fallback) snapshots, clones, and rollback — without degrading Path A's `<1 ms` pure-RAM rollback tier.
  - **Interactive PTY streaming (`RunInteractive`) & Named Persistent Sessions**: Bidirectional gRPC PTY sessions (`open_pty`) supporting streaming `stdin`/`stdout`, `stdin_eof`, live `TIOCSWINSZ` terminal resize (`resize(cols, rows)`), and named persistent sessions (`session_id`, `detach_on_disconnect`, scrollback `replay_bytes`, `ListPtySessions`, `ClosePtySession`).
  - **Multi-image CAS & offline OCI image management (`pumice-cas`)**: `ImageCasStore` deduplicates imported `ext4`/`erofs` rootfs trees into 4 KiB zstd chunks across images (`pumice image import|ls|inspect|rm|gc`).
  - **Developer surfaces**: `pumice` CLI, `pumice mcp` stdio JSON-RPC 2.0 server, `pumice-py` sync/async Python SDK ([`sdk/python/README.md`](sdk/python/README.md)), and `@pumice/sdk` zero-runtime-dependency TypeScript ESM SDK (`sdk/typescript/`). See [`docs/plans/2026-11-28-pumice-v02-roadmap.md`](docs/plans/2026-11-28-pumice-v02-roadmap.md) for wave status and roadmap tracking.

```text
  Host Control Plane (Layer B)                    MicroVM Guest (Layer A, default seccomp)
  +-----------------------------------------+     +--------------------------------------+
  | pumice CLI / mcp / pumice-py / @pumice/sdk    |                                      |
  |         | UDS gRPC        | HTTP /v1/*  |     |  pumice-agent (PID 1, static musl)   |
  |         +--------+--------+             |     |   - Port 0: exec / PTY / copy / rb   |
  |                  v                      |     |   - Port 1: 127.0.0.1:3128 proxy mux |
  |               pumiced ------------------+-VC--+-> - RO DAX rootfs (ext4 / EROFS)     |
  |      /           |           \          |     |   - tmpfs (huge=always) overlay      |
  | pumice-      pumice-      pumice-       |     |   - optional virtio-blk (pumice-disk)|
  | proxy        cas          disk          |     +--------------------------------------+
  | (TLS/MITM,  (branches,   (CoW sparse    |
  |  secrets)    diff, git)   snapshots)    |
  +-----------------------------------------+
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

*(Note: `Fork-to-first-exec` and `40 MiB` rollback p50 sit slightly over the 5 ms / 1 ms targets even on an idle host at `46bf82964` and were recovered in v0.2 Wave 2 via parallel memory revert and vCPU overlap; see [`docs/plans/2026-11-28-pumice-v02-roadmap.md`](docs/plans/2026-11-28-pumice-v02-roadmap.md) Section 3.)*

## Quickstarts

### 1. CLI

```bash
# Check host KVM, assets, and daemon health
pumice doctor

# Start local daemon (or install systemd --user service) and import an OCI image + warm C0 baseline
pumice daemon start
pumice daemon install
# Optional: enable loopback HTTP gateway on systemd --user via chmod 600 EnvironmentFile
pumice daemon install --http-addr 127.0.0.1:8080 --http-auth-token-file ~/.config/pumice/http-token.env
pumice daemon uninstall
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
  --deny-connect \
  --secret OPENAI_API_KEY=env:HOST_OPENAI_KEY@api.openai.com \
  --workspace-branch agent-fix --workspace-mount /workspace
pumice sandbox update-network <sandbox-id> --allow-host api.anthropic.com:443
pumice sandbox reload-secrets <sandbox-id> --secret ANTHROPIC_API_KEY=env:HOST_ANTHROPIC_KEY@api.anthropic.com
# Human and JSON sandbox output (`src/pumice-cli/src/output.rs`) surfaces `Deny CONNECT` parity alongside proxy/TLS/MITM settings.
pumice workspace pull <sandbox-id> --branch agent-fix --message "agent edits"
pumice workspace diff main agent-fix --patch
pumice workspace merge-back --base main --target agent-fix --host-dir ./my-repo \
  --git-mode new-branch --git-branch pumice/agent-fix

# Multi-image CAS inspection and blob GC
pumice image ls
pumice image inspect <image-name>
pumice image gc

# Named persistent PTY sessions (detach -> list -> reattach -> close)
pumice sandbox run -it --session dev --detach-on-disconnect <sandbox-id> -- /bin/sh
pumice sandbox sessions <sandbox-id>
pumice sandbox attach <sandbox-id> dev --replay-bytes 4096 --cols 120 --rows 40
pumice sandbox close-session <sandbox-id> dev
```

### 2. MCP Server (`pumice mcp`)

`pumice mcp` speaks newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` with strict stdout hygiene (zero non-JSON bytes on stdout; diagnostics go to `stderr`) and 64 KiB output bounding (`DEFAULT_MAX_OUTPUT_BYTES`) on command streams and workspace patches.

Exposed tools:
- **Sandboxes**: `sandbox_capabilities`, `sandbox_create`, `sandbox_list`, `sandbox_get`, `sandbox_run`, `sandbox_copy_to`, `sandbox_copy_from`, `sandbox_remove`, `sandbox_fork`, `sandbox_rollback`, `sandbox_update_network`, `sandbox_reload_secrets` (`sandbox_create` and `sandbox_fork` accept optional `network`, `workspace`, and `disk` objects).
- **Checkpoints**: `checkpoint_create`, `checkpoint_list` (filters: `sandbox_id`, `parent_checkpoint_id`, `ancestor_checkpoint_id`, `labels`, plus `tree: true`), `checkpoint_remove` (`force`, `recursive`).
- **Workspaces**: `workspace_snapshot`, `workspace_branches`, `workspace_fork`, `workspace_remove`, `workspace_diff`, `workspace_push`, `workspace_pull`, `workspace_merge_back`.
- **Persistent Disks (`pumice-disk`)**: `pumice_disk_create`, `pumice_disk_get`, `pumice_disk_list`, `pumice_disk_delete`, `pumice_disk_snapshot`, `pumice_disk_clone`, `pumice_disk_rollback`.
- **Images & CAS (`pumice-cas`)**: `pumice_image_list`, `pumice_image_inspect`, `pumice_image_rm`, `pumice_image_gc` (operate directly on the host images directory / `ImageCasStore`, without requiring `pumiced` to be running).
- **Named PTY Sessions**: `pumice_pty_session_list`, `pumice_pty_session_close`.

### 3. Python SDK (`pumice-py`)

Install editable into a virtualenv:

```bash
cd sdk/python && uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
```

See runnable end-to-end scripts under [`examples/README.md`](examples/README.md):
- [`examples/rl_rollout_pool.py`](examples/rl_rollout_pool.py) — parallel sibling `RolloutPool` with `<1 ms` in-place rollbacks and multi-level `C0 -> C1` checkpoint trees.
- [`examples/coding_agent_workspace.py`](examples/coding_agent_workspace.py) — host-side CAS workspace branching, zero-trust secret placeholders, egress allowlisting (with optional Wave 3 HTTPS TLS / MITM & persistent disk flags), diffing, and drift-checked Git merge-back.
- [`examples/swe_bench_eval_loop.py`](examples/swe_bench_eval_loop.py) — parallel SWE-bench-style candidate patch evaluation with `RolloutPool`, per-candidate CAS branches (`workspace_snapshot`/`branch`/`push`/`pull`/`diff`), `<1 ms` rollback, and optional `--metrics-addr` `/metrics` Prometheus delta summary.
- [`examples/http_gateway_agent.ts`](examples/http_gateway_agent.ts) — TypeScript coding-agent lifecycle, `copyInBytes`/`copyOutBytes` file transfer, `runStream` streaming execution, live `updateNetwork`/`reloadSecrets`/`rollback`, and `RolloutPool` over the opt-in loopback HTTP/OpenAPI 3.1 gateway (`@pumice/sdk`).

#### Wave 3 Python SDK Highlights (`pumice-py`)

- **HTTPS Upstream TLS & Opt-In MITM (`NetworkConfig`)**:
  - **Mode 1 (`ProxyUpstreamTlsMode.ALL_ALLOWLISTED`)**: Guest sends plaintext HTTP to the local tunnel proxy (`http://127.0.0.1:3128`); `pumice-proxy` upgrades to HTTPS upstream for allowlisted hosts (`upstream_tls_hosts` optional filter with `ProxyUpstreamTlsMode.MATCHED_HOSTS`) and injects real secrets on the host without MITM certs.
  - **Mode 2 (`enable_mitm=True`)**: Guest speaks standard HTTPS `CONNECT` through `127.0.0.1:3128`; `pumice-proxy` terminates TLS only for `mitm_hosts` using an ephemeral per-sandbox CA (`SandboxNetworkInfo.mitm_ca_cert_pem` / `mitm_ca_guest_path`) so placeholder secrets can be swapped transparently in headers, query params, or bodies.
  - **Response Compression-Scrubbing Hardening**: In both Mode 1 (plain HTTP / TLS upgrade) and Mode 2 (`CONNECT` MITM), whenever an outbound request injects a secret or targets a host with a bound secret in `SecretVault`, `pumice-proxy` overrides `Accept-Encoding` to `identity` so compressed upstream responses (`gzip`, `br`, `zstd`) cannot bypass Aho-Corasick secret scrubbing. Requests to non-secret allowlisted hosts keep `Accept-Encoding` intact for full pass-through throughput.

```python
from pumice import NetworkConfig, ProxyUpstreamTlsMode, PumiceClient, SecretPlaceholderConfig

net = NetworkConfig(
    enabled=True,
    allowed_hosts=["api.openai.com:443"],
    upstream_tls_mode=ProxyUpstreamTlsMode.MATCHED_HOSTS,
    upstream_tls_hosts=["api.openai.com"],
    enable_mitm=True,
    mitm_hosts=["api.openai.com"],
    mitm_ca_guest_path="/etc/ssl/pumice-mitm-ca.pem",
)
secret = SecretPlaceholderConfig(
    name="OPENAI_API_KEY",
    allowed_hosts=["api.openai.com"],
    host_env_var="HOST_OPENAI_KEY",
)
```

- **Persistent CoW Workspace Disks (`pumice-disk`)**:
  Create sparse `ext4` disks, attach them via `PersistentDiskConfig` on `create()` / `fork()`, and manage `FICLONE` reflink snapshots, clones, and rollbacks on `PumiceClient` / `AsyncPumiceClient`:

```python
from pumice import PersistentDiskConfig, PumiceClient

with PumiceClient() as client:
    disk = client.create_disk("cargo-cache", size_bytes=2 * 1024**3, label="deps")
    with client.fork(
        checkpoint_id,
        disk=PersistentDiskConfig(disk_id=disk.id, mount_path="/mnt/persist"),
    ) as sb:
        sb.run(["/bin/sh", "-c", "echo cached > /mnt/persist/build.stamp"])
    client.snapshot_disk(disk.id, "warm-deps")
    cloned = client.clone_disk(disk.id, "cargo-cache-branch", source_snapshot_id="warm-deps")
    client.rollback_disk(disk.id, "warm-deps")
```

- **Interactive PTY Streaming (`open_pty`) & Named Persistent Sessions (`attach_pty`)**:
  Open a bidirectional `PtySession` (`Sandbox.open_pty`) or `AsyncPtySession` (`AsyncSandbox.open_pty`) backed by `SandboxService.RunInteractive`. Pass `session_id` and `detach_on_disconnect=True` to keep the PTY alive across disconnects, inspect sessions with `list_pty_sessions()`, reattach with scrollback replay via `attach_pty(session_id, replay_bytes=...)`, and terminate via `close_pty_session(session_id)`:

```python
with sb.open_pty(["/bin/sh"], cols=100, rows=32) as pty:
    pty.write("stty size\n")
    pty.resize(120, 40)
    pty.write("stty size\nexit\n")
    pty.send_eof()
    res = pty.read_until_exit()
    print(res.stdout)

# Named persistent PTY session (detach -> list -> reattach -> close)
with sb.open_pty(["/bin/sh"], session_id="dev", detach_on_disconnect=True) as pty:
    pty.write("export MY_VAR=ok; echo BEFORE_DETACH\n")
    for ev in pty.events():
        if ev.stdout and b"\nBEFORE_DETACH" in ev.stdout:
            break
sessions = sb.list_pty_sessions()
with sb.attach_pty("dev", replay_bytes=4096) as attached:
    attached.write('echo "$MY_VAR"; exit 0\n')
    print(attached.read_until_exit().stdout)
sb.close_pty_session("dev")
```

### 4. Loopback HTTP/OpenAPI 3.1 Gateway & TypeScript SDK (`@pumice/sdk`)

`pumiced` exposes an opt-in loopback-only REST + OpenAPI 3.1 gateway (`--http-addr <LOOPBACK_ADDR>`, optional `--http-auth-token <TOKEN>` bearer authentication; disabled by default) alongside the UDS gRPC server. `pumice daemon install` also accepts `--http-addr <ADDR>` (loopback-validated) and `--http-auth-token-file <PATH>` (rendered as `EnvironmentFile=` in `pumiced.service` with `chmod 600` / `mode & 0o077 == 0` enforcement on install, keeping bearer tokens out of `ExecStart=`):

- **Discovery & Health**: `GET /v1/healthz`, `GET /openapi.json` (OpenAPI 3.1 schema), `GET /v1/capabilities` (with `host.host_arch` in `HostDiagnostics`).
- **Sandboxes & Checkpoints**: `/v1/sandboxes` (create, list, get, remove), `/v1/sandboxes/{id}/run`, `POST /v1/sandboxes/{id}/run/stream` (streaming command execution), `PUT/GET /v1/sandboxes/{id}/files` (guest file copy-in/copy-out), `/v1/sandboxes/{id}/rollback`, `/v1/sandboxes/{id}/network`, `/v1/sandboxes/{id}/reload-secrets`, `/v1/sandboxes/{id}/checkpoints`, `/v1/sandboxes/{id}/pty-sessions`, `/v1/checkpoints`, `/v1/checkpoints/{id}/fork`, plus `/v1/workspaces/*` and `/v1/disks/*` routes.

```bash
# Start pumiced with the loopback HTTP/OpenAPI 3.1 gateway enabled
pumiced --http-addr 127.0.0.1:8080 --http-auth-token dev-secret-token

# Or install systemd --user service with EnvironmentFile bearer token isolation
printf 'PUMICE_HTTP_AUTH_TOKEN=dev-secret-token\n' > ~/.config/pumice/http-token.env
chmod 600 ~/.config/pumice/http-token.env
pumice daemon install \
  --http-addr 127.0.0.1:8080 \
  --http-auth-token-file ~/.config/pumice/http-token.env

# Inspect OpenAPI 3.1 schema and daemon health
curl -fsS http://127.0.0.1:8080/v1/healthz
curl -fsS http://127.0.0.1:8080/openapi.json | head -n 20
```

The zero-runtime-dependency TypeScript ESM SDK (`sdk/typescript/`, `@pumice/sdk`, Node `>= 22.0.0`) provides `PumiceClient`, `SandboxHandle`, `RolloutPool`, and `PumiceError` over this HTTP gateway (including `runStream`, `copyIn`/`copyInBytes`, and `copyOut`/`copyOutBytes`):

```ts
import { PumiceClient } from "@pumice/sdk";

const client = new PumiceClient({
  baseUrl: "http://127.0.0.1:8080",
  authToken: process.env.PUMICE_HTTP_AUTH_TOKEN,
});

const caps = await client.capabilities();
console.log(caps.daemon_version, caps.host.host_arch);

const sb = await client.forkSandbox("<C0_ID>", { name: "ts-worker" });
await sb.copyInBytes(new TextEncoder().encode("hello\n"), "/tmp/hello.txt");
const bytes = await sb.copyOutBytes("/tmp/hello.txt");
for await (const ev of sb.runStream(["/bin/cat", "/tmp/hello.txt"])) {
  if (ev.type === "stdout" || ev.type === "stderr") console.log(ev);
}
await sb.updateNetwork({ enabled: true, allowed_hosts: ["api.openai.com:443"], deny_connect: true });
await sb.reloadSecrets({
  secrets: [{ name: "OPENAI_API_KEY", allowed_hosts: ["api.openai.com"], host_env_var: "HOST_OPENAI_KEY" }],
});
await sb.rollback();
await sb.remove({ force: true });
```

See [`examples/http_gateway_agent.ts`](examples/http_gateway_agent.ts) and [`examples/README.md`](examples/README.md) for a full runnable example.

### 5. Offline Assets & Live `/dev/kvm` Smoke Verification

Build or verify `x86_64` (default) or `aarch64` (`tools/pumice-assets/kernel-aarch64.fragment`) offline assets with `tools/pumice-assets/build-assets.sh`, and smoke-boot Firecracker over read-only `virtio-pmem` + DAX with `tools/pumice-assets/smoke-boot.sh`:

```bash
# Verify both rootfs.ext4 and rootfs.erofs sequentially on /dev/kvm (auto also runs both when present)
./tools/pumice-assets/smoke-boot.sh \
  --rootfs-fs both \
  --firecracker ./build/cargo_target/x86_64-unknown-linux-musl/release/firecracker \
  --assets-dir ~/.local/share/pumice/assets/default

# Select a single rootfs format (auto, ext4, erofs, or both)
./tools/pumice-assets/smoke-boot.sh --rootfs-fs erofs

# ARM64 asset scaffolding (cross-build or native aarch64)
./tools/pumice-assets/build-assets.sh --arch aarch64 --rootfs-fs both --output-dir /tmp/pumice-arm64-assets
```

### 6. Release Packaging, Zero-Root Installer & CI

Build and verify a self-contained release archive (`pumice-<version>-linux-<arch>.tar.gz`) containing static musl `firecracker` and `pumice-agent`, release `pumiced`, `pumice`, and `pumice-bench`, `pumice-py` wheel/sdist (`uv build`), `systemd/pumiced.service.template` (`Delegate=yes`, `PUMICE_STRICT_DISK_CHECKPOINT=1`), optional guest `assets/`, `install.sh`, `LICENSE`, `PUMICE.md`, and deterministic `SHA256SUMS`:

```bash
# Build, package, and run end-to-end verification (SHA256SUMS + binary smoke + install.sh --no-systemd)
./tools/pumice-release/package-release.sh \
  --version 0.3.0 \
  --assets-dir ~/.local/share/pumice/assets/default \
  --output-dir /tmp/pumice-release \
  --verify

# Zero-root user-local installation from the extracted tarball
tar -xzf /tmp/pumice-release/pumice-0.3.0-linux-x86_64.tar.gz
cd pumice-0.3.0-linux-x86_64
./install.sh --prefix ~/.local --dry-run
./install.sh --prefix ~/.local --install-systemd
pumice doctor
```

See [`tools/pumice-release/README.md`](tools/pumice-release/README.md) for all packaging/installer flags (`--skip-build`, `--skip-python`, `--assets-dir`, `--no-systemd`, `--install-systemd`, `--dry-run`) and [`.github/workflows/pumice.yml`](.github/workflows/pumice.yml) for the automated Rust, Python (`pumice-py`), TypeScript (`@pumice/sdk` build/typecheck/lint/test), live CLI/MCP hot-reload `/dev/kvm` E2E, and release verification CI gates.

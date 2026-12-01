# Pumice

[![Pumice CI](https://github.com/pumice-sh/pumice/actions/workflows/pumice.yml/badge.svg?branch=main)](https://github.com/pumice-sh/pumice/actions/workflows/pumice.yml)
[![Website](https://img.shields.io/badge/web-pumice.sh-blue)](https://pumice.sh)
![Version](https://img.shields.io/badge/version-0.4.0-blue)
![Rust](https://img.shields.io/badge/rust-2024%20edition-orange?logo=rust)
![Platform](https://img.shields.io/badge/platform-Linux%20KVM%20%28x86__64%20%7C%20aarch64%20cross%29-lightgrey?logo=linux)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

Pumice is a Linux/KVM microVM sandbox engine built on an embedded Firecracker VMM (`pumice-vmm`) for RL rollouts, coding-agent evals, tree-search, and self-hosted agent workspaces. It gives each agent run a dedicated hardware-virtualized kernel, resets dirty guest memory in place in under a millisecond under default seccomp, and keeps real credentials and writable source history on the host.

---

## Why Pumice Exists (First-Principles Design)

Containers share a host kernel; generic cloud VMs take tens or hundreds of milliseconds to fork or reset and expect secrets or stateful disks inside the guest. Pumice splits the stack into a fast KVM hot path (**Layer A**) and host-side platform services (**Layer B**) so adding secrets, networking, or workspaces never slows down fork or rollback:

1. **Sub-millisecond in-place rollback (`<1 ms`) under default seccomp**: `pumiced` tracks dirty guest RAM via `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` and coalesces ranges into `process_madvise(MADV_DONTNEED)` calls (`PUT /vm/rollback`), dropping dirty private pages back to the read-only `C0` snapshot file. `VirtioConsole` advances a monotonic non-zero `rollback_epoch` instead of tearing down connections, so `pumice-agent` is ready for the next exec immediately.
2. **2–4 ms warm fork and ~0.22x PSS RAM density**: Offline `pumice image import` flattens OCI images into 2 MiB-aligned read-only DAX `ext4` or `EROFS` images paired with a static musl `pumice-agent` PID 1 and an in-guest `tmpfs` (`huge=always`) writable overlay. Pre-warmed VMMs in `SpareVmmPool` load shared `MAP_PRIVATE` `C0` memory, sharing clean pages across 16 concurrent siblings at roughly one fifth of private RSS.
3. **Zero-trust host secrets and rootless egress**: Outbound traffic from `127.0.0.1:3128` inside the guest multiplexes over `VirtioConsole` Port 1 (`NetOpen`/`NetData`/`NetClose`) into host-side `pumice-proxy`. No TAP interfaces or `CAP_NET_ADMIN` are required. Real tokens live only in host env vars or `chmod 600` files (`SecretVault`), placeholders stay in the guest, compressed responses are refused on secret-bound routes (`Accept-Encoding: identity`) before Aho-Corasick response scrubbing, and allowlists or secrets reload without restarting sandboxes.
4. **Host-side CAS workspaces without guest FUSE**: `pumice-cas` snapshots directories into content-addressed blobs, forks `O(1)` branches, syncs incremental deltas over Port 0, checks host drift, and exports unified diffs or clean Git branches back to the repo. When multi-GB caches (`target/`, `node_modules/`) are needed, `pumice-disk` attaches an explicit `virtio-blk` sparse `ext4` disk with host `FICLONE` reflink snapshots instead of polluting the pure-RAM rollback tier.
5. **Agent-facing interfaces**: UDS gRPC (`SandboxService`), an opt-in loopback REST + OpenAPI 3.1 gateway (`--http-addr`, `--http-auth-token`), a 36-tool stdio JSON-RPC 2.0 MCP server (`pumice mcp`), CLI UX (`pumice setup`, `pumice doctor` with actionable fixes, `-v ./dir:/workspace`), `pumice` Python SDK (sync/async + `RolloutPool` + `open_pty`), and zero-dependency `@pumice/sdk` for Node 22+ / Bun.

---

## Architecture & End-to-End Dataflow

```text
  Host Control Plane (Layer B)                      MicroVM Guest (Layer A, default seccomp)
  +-------------------------------------------+     +----------------------------------------+
  | pumice CLI / pumice mcp / SDKs            |     | pumice-agent (PID 1, static musl)      |
  |        | UDS gRPC        | HTTP /v1/*     |     |  - Port 0: exec / PTY / file sync / rb |
  |        +--------+--------+                |     |  - Port 1: 127.0.0.1:3128 proxy mux    |
  |                 v                         |     |  - RO DAX rootfs (ext4 or EROFS)       |
  |              pumiced                      |     |  - tmpfs (huge=always) writable overlay|
  |     (SpareVmmPool, C0/C1/C2, cgroup v2)   |     |  - optional virtio-blk (pumice-disk)   |
  |        |            |             |       |     +-------------------^--------------------+
  |  ctrl.sock     net.sock       host CAS    |                         | VirtioConsole
  |        |            |             |       |                         | (epoch-fenced)
  |  +-----v----+  +----v-----+  +----v-----+ |                         |
  |  |pumice-vmm|  |  pumice- |  | pumice-  |-+-------------------------+
  |  |(seccomp) |  |  proxy   |  | cas/disk |
  |  +----------+  |TLS/MITM  |  |diff/CoW  |
  |                |secrets   |  +----------+
  |                +----------+
  +-------------------------------------------+
```

Forks pull an idle `pumice-vmm` child from `SpareVmmPool`, map the parent's `MAP_PRIVATE` `C0` memory, notify `pumiced` over `ctrl.sock`, and hand control directly to the running `pumice-agent` loop without reconnecting VirtIO sockets or booting a kernel. Blocking wait on idle vCPUs relies on kernel KVM halt-polling (`halt_poll_ns = 200000`) in the guest paired with cooperative `std::thread::yield_now()` backoff in `VirtioConsole`, avoiding single-CPU co-location spin stalls.

---

## Live `/dev/kvm` Benchmarks

Measured with `tools/pumice-bench` against the static musl `pumice-vmm` release binary (default production seccomp, never `--no-seccomp`), `pumiced`, `pumice`, and verified offline Linux assets on `x86_64` (16 logical CPUs, Linux `7.0.14-30-pve`, `kvm.halt_poll_ns=200000`).

Host note: this container ran with competing external background load (`loadavg` `12.9` to `16.4`, flagged `CONTENDED` by `pumice-bench`). Thresholds stayed unrelaxed.

### 1. Six-Gate Acceptance Suite (`--rootfs-fs both`, Contended Host)

| Gate | Target | `ext4` (70 MiB, `loadavg 14.8–16.4`) | `erofs` (28 MiB, `loadavg 13.4–14.8`) |
| --- | --- | --- | --- |
| 1a. Control ping RTT (`VMM <-> agent`) p50 | `< 50 us` | `45.6 us` (`p95 54.8`) **PASS** | `45.3 us` (`p95 55.9`) **PASS** |
| 1a (`--colocation`, single CPU pinned) p50 | `< 50 us` | `47.8 us` (`p95 55.6`) **PASS** | — |
| 1b. Minimal `/bin/echo` over UDS gRPC p50 | `< 2.0 ms` | `1.091 ms` **PASS** | `1.101 ms` **PASS** |
| 2. Warm fork-to-first-exec p50 | `< 5.0 ms` | `3.535 ms` (fork `1.050 ms`) **PASS** | `4.143 ms` (fork `1.022 ms`) **PASS** |
| 3 (1 MiB). In-place rollback p50 | `< 1000 us` | `656.0 us` (2608 pages) **PASS** | `1816.0 us` (2943 pages) **FAIL** |
| 3 (16 MiB). In-place rollback p50 | `< 1000 us` | `838.0 us` (6251 pages) **PASS** | `2080.0 us` (6575 pages) **FAIL** |
| 3 (40 MiB). In-place rollback p50 | `< 1000 us` | `1013.0 us` (12480 pages) **FAIL** | `2295.0 us` (12825 pages) **FAIL** |
| 4. Idle host CPU (5s window) | `< 0.10%` | `0.0185% vCPU` **PASS** | `0.0184% vCPU` **PASS** |
| 5. 16 concurrent siblings RSS / PSS | `PSS << RSS` | `46.1 / 10.0 MiB (0.22x)` **PASS** | `37.6 / 9.3 MiB (0.25x)` **PASS** |
| 6. `pumice mcp` stdio workflow | `0 non-JSON, 10 steps` | `13 lines / 0 / 10 steps` **PASS** | `13 lines / 0 / 10 steps` **PASS** |

*On a contended host (`loadavg 13.4–16.4`), `ext4` clears 1 MiB and 16 MiB rollback under 1 ms and misses 40 MiB by 13 us (`985.0 us` at lower ~8.5 load); read-only `erofs` cuts rootfs size by 42 MiB and drops 16-sibling mean RSS to 37.6 MiB, at higher rollback cost under heavy scheduling pressure.*

### 2. Concurrent Lifecycle Soak (`--soak`, `ext4`, `4` workers, `15.62s`)

Full lifecycle stress loop (`fork -> exec -> rollback -> PTY attach/detach -> workspace sync -> destroy`) at `loadavg 12.88 -> 14.24`:

- **Throughput**: `464` iterations in `15.62s` (`29.71 iter/s`); `fork p50 = 1.026 ms`, `full iteration p50 = 127.522 ms`.
- **Resource & leak checks (`PASSED`)**: `pumiced` open FDs `60 -> 60 (+0)`, `pumice-bench` open FDs `15 -> 15 (+0)`, zombie children `0 -> 0`, child processes `8 -> 8 (+0)`, leaked sandboxes `0`.

### Reproduce Locally

```bash
# Build static musl pumice-vmm & pumice-agent, release host binaries, and offline assets first
./build/cargo_target/release/pumice-bench \
  --vmm-bin ./build/cargo_target/x86_64-unknown-linux-musl/release/pumice-vmm \
  --pumiced-bin ./build/cargo_target/release/pumiced \
  --pumice-bin ./build/cargo_target/release/pumice \
  --assets-dir ~/.local/share/pumice/assets/default \
  --rootfs-fs both

# Verify single-CPU vCPU/VMM/client co-location RTT + JSON output
./build/cargo_target/release/pumice-bench \
  --vmm-bin ./build/cargo_target/x86_64-unknown-linux-musl/release/pumice-vmm \
  --pumiced-bin ./build/cargo_target/release/pumiced \
  --pumice-bin ./build/cargo_target/release/pumice \
  --rootfs-fs ext4 \
  --colocation \
  --json-out /tmp/pumice-bench.json
```

---

## Quickstart

### 1. Host Setup & Sandbox Loop (`pumice` CLI)

```bash
# Provision & verify offline assets, then check /dev/kvm, seccomp, cgroup v2, and daemon health
pumice setup --from-dir /path/to/assets --start-daemon
# or: pumice setup --from-url https://.../pumice-assets.tar.gz --sha256 <hex>
pumice doctor

# Import an OCI image and capture a warm C0 baseline checkpoint
pumice image import alpine:3.21 --warm
pumice checkpoint ls --tree

# Fork with a container-style host directory mount (backed by host CAS; no guest FUSE)
pumice sandbox fork <checkpoint-id> -v ./my-repo:/workspace
pumice sandbox run <sandbox-id> -- /bin/sh -c "echo dirty > /tmp/x"
pumice sandbox rollback <sandbox-id>

# Egress allowlist + zero-trust host secret placeholder + live hot-reload
pumice sandbox fork <checkpoint-id> \
  --allow-host api.openai.com:443 --deny-connect \
  --secret OPENAI_API_KEY=env:HOST_OPENAI_KEY@api.openai.com \
  -v ./my-repo:/workspace
pumice sandbox update-network <sandbox-id> --allow-host api.anthropic.com:443
pumice sandbox reload-secrets <sandbox-id> --secret ANTHROPIC_API_KEY=env:HOST_ANTHROPIC_KEY@api.anthropic.com

# Persistent named PTY session (detach -> inspect -> reattach with scrollback -> close)
pumice sandbox run -it --session dev --detach-on-disconnect <sandbox-id> -- /bin/sh
pumice sandbox sessions <sandbox-id>
pumice sandbox attach <sandbox-id> dev --replay-bytes 4096 --cols 120 --rows 40
pumice sandbox close-session <sandbox-id> dev
```

### 2. Python SDK (`pumice`)

```bash
pip install pumice
# or from source: cd sdk/python && uv venv .venv && uv pip install --python .venv/bin/python -e ".[dev]"
```

```python
from pumice import PumiceClient

with PumiceClient() as client:
    with client.rollout_pool(checkpoint_id="cp-...", size=8) as pool:
        def eval_patch(sb, patch_bytes: bytes) -> bool:
            sb.copy_in_bytes(patch_bytes, "/testbed/patch.diff")
            sb.run(["git", "apply", "/testbed/patch.diff"])
            return sb.run(["pytest", "-q"]).ok

        results = pool.map(eval_patch, patches)  # rolls back each sibling <1 ms between runs
```

Full API examples (HTTPS upstream TLS, MITM Git CA, persistent `pumice-disk` CoW disks, `open_pty`): [`sdk/python/README.md`](sdk/python/README.md) and [`examples/README.md`](examples/README.md).

### 3. Loopback HTTP/OpenAPI 3.1 Gateway & TypeScript SDK (`@pumice/sdk`)

`pumiced` exposes an opt-in loopback REST + OpenAPI 3.1 gateway (`--http-addr`, `--http-auth-token` or `--http-auth-token-file` with `chmod 600` enforcement in `pumice daemon install`), consumed by [`@pumice/sdk`](sdk/typescript/README.md) (Node 22+ / Bun, zero runtime dependencies):

```bash
pumiced --http-addr 127.0.0.1:8080 --http-auth-token dev-secret-token
curl -fsS http://127.0.0.1:8080/v1/healthz
```

### 4. MCP Server (`pumice mcp`)

`pumice mcp` speaks newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` (64 KiB output bounds, zero non-JSON stdout noise), exposing 36 tools across sandboxes, checkpoints, CAS workspaces, `pumice-disk` persistent disks, `pumice-cas` images, and named PTY sessions (or `--profile agent` for the slim 7-tool policy-safe surface).

### 5. Remote Agent Out of Sandbox (macOS/Local Agent ↔ Remote Linux KVM)

Keep the LLM coding agent on your local workstation (for example macOS) while running hardware-isolated Firecracker microVMs on a remote Linux `/dev/kvm` host across three isolated planes:

1. **Execution plane (`pumiced` HTTP/MCP gateway + dual-role RBAC)**:
   - Start `pumiced` behind TLS/VPN/SSH tunnel with `--http-allow-remote` and a >= 32-char operator `--http-auth-token` (`PUMICE_HTTP_AUTH_TOKEN`):
     ```bash
     pumiced --http-addr 0.0.0.0:8443 --http-allow-remote \
       --http-auth-token "$PUMICE_OPERATOR_TOKEN"
     ```
   - Mint short-lived, sandbox- and branch-scoped **Agent** tokens via `POST /v1/agent-tokens` (or set static `--http-agent-token`). Agent tokens can only call `POST /mcp` (`403` on `/v1/**`, `-32003` on sandbox/branch scope mismatch) and expose strictly 7 zero-`host_path` tools (`sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `sandbox_checkpoint`, `sandbox_rollback`, `sandbox_fork`, `workspace_diff`).
   - Connect any local stdio MCP client (Claude Desktop, Cursor, Claude Code) via the stdout-clean stdio-to-HTTP bridge:
     ```bash
     pumice mcp --remote-url https://kvm-host:8443 --token "$PUMICE_AGENT_TOKEN"
     ```
2. **Storage plane (incremental CAS delta sync)**:
   - Push a local repo to the remote CAS store (queries `POST /v1/cas/missing-blobs`, uploads only missing blobs via `PUT /v1/cas/blobs/{digest}`, commits via `POST /v1/cas/commits`; `.git` is ignored locally):
     ```bash
     pumice workspace push --remote https://kvm-host:8443 \
       --token "$PUMICE_OPERATOR_TOKEN" --branch feature/base ./my-repo
     ```
   - Pull remote agent changes back as a compressed delta (`POST /v1/cas/export-delta`) and preview/apply with drift checks:
     ```bash
     pumice workspace pull --remote https://kvm-host:8443 \
       --token "$PUMICE_OPERATOR_TOKEN" --base feature/base --branch feature/agent \
       ./my-repo --dry-run
     pumice workspace pull --remote https://kvm-host:8443 \
       --token "$PUMICE_OPERATOR_TOKEN" --base feature/base --branch feature/agent \
       ./my-repo
     ```
3. **Host-RCE merge-back guards (`merge_guard`)**:
   - Any delta or `pumice workspace merge-back --remote ...` touching `.git` / `.git/**` is unconditionally rejected.
   - Changes touching host auto-execution surfaces (`.vscode/**`, `.cursor/**`, `.claude/**`, `.github/workflows/**`, `.envrc`, `Makefile`, `GNUmakefile`, `build.rs`, `package.json`, `pyproject.toml`, `Cargo.toml`) emit security warnings and are blocked by default until reviewed with `--dry-run` and explicitly permitted with `--allow-high-risk`.

### 6. Offline Assets & Release Packaging

```bash
# Build rootfs.ext4 + rootfs.erofs + kernel and smoke-boot both on /dev/kvm
./tools/pumice-assets/build-assets.sh --rootfs-fs both --output-dir ~/.local/share/pumice/assets/default
./tools/pumice-assets/smoke-boot.sh --rootfs-fs both

# Build & verify self-contained release tarball (x86_64 or aarch64)
./tools/pumice-release/package-release.sh \
  --version 0.4.0 --assets-dir ~/.local/share/pumice/assets/default --output-dir /tmp/pumice-release --verify
```

---

## Explicit Non-Goals & Current Limits

- **Linux `/dev/kvm` only**: macOS local desktop VM parity is out of scope (`ADR-0001`).
- **No runtime OCI in the guest**: `containerd`, `runc`, and OverlayFS never run inside microVMs (`ADR-0002`).
- **No guest FUSE and no host `CAP_NET_ADMIN`**: workspace state syncs over VirtIO console into host CAS; outbound networking tunnels through `pumice-proxy` without TAP devices (`ADR-0003`, `ADR-0004`).
- **ARM64 status**: Pumice crates (including `pumice-vmm`) cross-check for `aarch64-unknown-linux-gnu` and static musl `pumice-agent` builds in CI, and `tools/pumice-assets/kernel-aarch64.fragment` exists, but physical `aarch64 /dev/kvm` runtime validation has not yet run.
- **Host load sensitivity**: Gate 3 `<1 ms` p50 holds on quiet or moderately loaded hosts; heavy host CPU contention can push 40 MiB `ext4` or `erofs` rollback tails past 1 ms.

---

## Architecture Decision Records & Repo Map

| Area | Path | Purpose |
| --- | --- | --- |
| ADRs | [`docs/adr/`](docs/adr/0001-fork-rollback-engine-base-with-host-side-platform-extensions.md) | Engine split (`0001`), offline OCI (`0002`), no guest FUSE (`0003`), proxy tunnel (`0004`) |
| Embedded VMM | [`src/pumice-vmm/`](src/pumice-vmm/), [`src/vmm/`](src/vmm/) | `pumice-vmm` + VMM core: `MADV_DONTNEED` rollback, dirty tracking, `VirtioConsole` epochs |
| Control plane | [`src/pumice-daemon/`](src/pumice-daemon/) | gRPC + HTTP/OpenAPI + Prometheus daemon, `SpareVmmPool`, [`cgroup/`](src/pumice-daemon/src/cgroup/) |
| Guest PID 1 | [`src/pumice-agent/`](src/pumice-agent/) | Static musl guest supervisor: Port 0 exec/PTY/copy/sync, Port 1 `127.0.0.1:3128` mux |
| Host storage | [`src/pumice-cas/`](src/pumice-cas/) / [`src/pumice-disk/`](src/pumice-disk/) | Workspace CAS & `ImageCasStore`, `FICLONE` sparse `ext4` CoW disks |
| Host proxy | [`src/pumice-proxy/`](src/pumice-proxy/) | Allowlist egress proxy, TLS/MITM Git CA, host secret swap & response scrubbing |
| CLI & MCP | [`src/pumice-cli/`](src/pumice-cli/) | `pumice` CLI (`setup`, `doctor`, `sandbox`, `workspace`, `image`, `disk`, `mcp`) |
| SDKs & examples | [`sdk/python/`](sdk/python/README.md), [`sdk/typescript/`](sdk/typescript/README.md), [`examples/`](examples/README.md) | Python gRPC SDK, TypeScript REST SDK, RL/SWE-bench/agent scripts |
| Bench & release | [`tools/pumice-bench/`](tools/pumice-bench/Cargo.toml), [`tools/pumice-assets/`](tools/pumice-assets/README.md), [`tools/pumice-release/`](tools/pumice-release/README.md) | Live KVM 6-gate & `--soak` suite, rootfs/kernel builder, tarball packager |
| CI | [`.github/workflows/pumice.yml`](.github/workflows/pumice.yml) | Automated Rust, embedded VMM, ARM64 cross-check, host matrix, Python, and TypeScript CI |

---

## Acknowledgments

Pumice builds on an embedded derivative of [Firecracker](https://github.com/firecracker-microvm/firecracker) (`Apache-2.0`) under `src/pumice-vmm/`, `src/vmm/`, `src/utils/`, `src/seccompiler/`, `src/acpi-tables/`, and `resources/seccomp/`, with upstream attributions preserved in [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`THIRD-PARTY`](THIRD-PARTY).

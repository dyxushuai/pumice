---
title: Pumice — Single-Host Agent Sandbox Engine (MVP 1) - Plan
type: feat
date: 2026-11-25
topic: single-host-agent-sandbox-mvp1
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-brainstorm
execution: code
---

# Pumice — Single-Host Agent Sandbox Engine (MVP 1) - Plan

## Goal Capsule

**Objective:** Enable coding agent orchestrators and existing coding agents on a single Linux/KVM host to spin up isolated sandboxes from warm baselines, run parallel attempts, and reset stateful trial environments at millisecond latency through an out-of-the-box local product, without manual microVM plumbing or host filesystem dependencies.

**Means:** Customize Firecracker with single-level shared-memory Warm Base Fork, same-process dirty-page in-place rollback, and a reconnect-free shared-memory control plane paired with a minimal static guest agent, exposed through a single local daemon, unified CLI, UDS gRPC API, and thin stdio MCP server.

**Product authority:** This artifact governs MVP 1 (single-level Warm Base Fork, same-process in-place rollback, reconnect-free shared-memory execution, pure-RAM ephemeral writable state, and the local daemon/CLI/UDS gRPC/MCP product shell). Surrounding areas—zero-TAP user-space networking, host credential injection, interactive PTY / In-Sandbox agent runners (MVP 2), and the Dev Container-inspired repo-centric runtime with declarative `C0` auto-warming, OCI image import, multi-branch CoW/LayerFS workspaces, and multi-language SDKs (MVP 3)—are outside active scope and recorded only as boundaries and forward interfaces.

**Open blockers:** None (`Resolve Before Planning` is empty).

---

## Product Contract

### Summary

This plan specifies MVP 1 of a standalone, single-host Linux/KVM coding agent sandbox runtime built on a customized Firecracker microVM engine. It pairs an out-of-the-box local product surface (one local daemon, unified CLI with `--json`, local UDS gRPC API with server reflection, built-in stdio MCP server, `doctor` diagnostics, and a self-bootstrapping minimal offline image) with three focused engine capabilities: single-level parallel Warm Base Fork sharing read-only memory pages, same-process in-place rollback to the warm baseline, and a reconnect-free shared-memory control plane over a pure-RAM ephemeral writable layer.

### Problem Frame

Coding agents running local edit-test loops, best-of-N attempts, and stateful integration tests (with running databases, caches, or build daemons) lose seconds to minutes on cold VM boots, dependency installs, and service restarts. Existing microVM sandboxes still incur tens to hundreds of milliseconds per clone or reset because snapshot restore spawns fresh VMs from disk or FUSE, `virtio-vsock` tears down active host-guest connections on restore (`TRANSPORT_RESET_EVENT`), and block-backed filesystems force guest page-cache flushes and host reflink copies. On top of runtime overhead, raw Firecracker requires operators to assemble kernels, rootfs images, per-VM sockets, and lifecycle orchestration by hand, blocking out-of-the-box adoption by existing coding agents and local harnesses.

### Work Relationships

<!-- ce-section: work-relationships -->

- **Active scope — MVP 1 (this plan):** Single-host Firecracker engine for single-level Warm Base Fork, same-process in-place rollback, reconnect-free shared-memory control plane, pure-RAM ephemeral writable layer, and the local daemon / CLI / UDS gRPC / stdio MCP product shell with offline base assets.
- **Sequenced follow-on — MVP 2 (not active):** Zero-TAP user-space networking over `virtio-net`, host-side transparent credential injection proxy (keeping API keys out of the guest), port exposure, interactive PTY streaming, and In-Sandbox agent wrappers (such as one-command `claude` / `codex` runners) layered over the MVP 1 daemon and additive gRPC API.
- **Sequenced follow-on — MVP 3 (not active):** Local-first, Dev Container-inspired repo-centric experience—declarative project config (high-value `devcontainer.json` subset such as `image`, `postCreateCommand`, `env`, `forwardPorts` that auto-warms a project `C0` baseline checkpoint), OCI/Docker image import to read-only base rootfs, read-only local repo anchoring with multi-branch CoW/LayerFS workspaces and explicit diff apply-back to the host, and first-class multi-language SDKs (Rust, Python, TypeScript).

### Actors

- A1. **Host Agent Harness / Test Orchestrator** — A programmatic coding agent loop, best-of-N controller, stateful test runner, or benchmark harness on the host that drives sandboxes directly over the local UDS gRPC API to exploit millisecond-scale warm forking and in-place rollback.
- A2. **Existing Coding Agent (MCP / CLI Client)** — An off-the-shelf host coding agent (such as Claude Code, Codex CLI, OpenCode, or Antigravity) that invokes sandbox lifecycle, execution, fork, and rollback tools through the built-in stdio MCP subcommand or `--json` CLI while keeping LLM credentials on the host.
- A3. **Human Developer / Operator** — Runs `doctor`, manages the local daemon and bundled offline assets, prepares warm base checkpoints, inspects running sandboxes, copies artifacts out, and runs latency benchmarks via the CLI.
- A4. **Guest Agent (In-VM PID 1)** — A minimal static Rust process inside each microVM that owns the guest side of the shared-memory control plane, spawns commands, streams stdout/stderr and exit codes, handles file transfer, and parks with near-zero CPU when idle.

### Requirements

**Warm Base Fork and In-Place Rollback Engine**

- R1. A sandbox MUST be able to capture a named warm baseline checkpoint (`C0`) that snapshots live guest memory, vCPU/device state, and in-RAM filesystem writes atomically.
- R2. The engine MUST support single-level parallel Warm Base Fork from any captured warm baseline (`C0`), spawning N concurrent isolated child microVMs that share `C0` read-only memory pages via copy-on-write (`MAP_PRIVATE`).
- R3. Any sandbox created from a warm baseline (`C0`) MUST support same-process in-place rollback back to `C0`, discarding dirty private guest memory pages and restoring vCPU/device state without spawning a new VMM process, recreating the KVM VM, or restarting pre-warmed guest services.
- R4. Each microVM MUST preserve Firecracker's `1:1` VMM-process-to-microVM hardware isolation boundary so untrusted code in one sandbox cannot access host resources or sibling sandboxes' memory.

**Shared-Memory Control Plane and Minimal Guest Agent**

- R5. Host-to-guest command execution and file transfer MUST run over a dedicated shared-memory control plane rather than `virtio-vsock`, remaining immediately usable after checkpoint, Warm Base Fork, and in-place rollback with zero connection teardown or handshake reconnect.
- R6. The control plane MUST support executing non-interactive commands (argv, env overrides, working directory, timeout) with streaming stdout/stderr, exit code reporting, and cancellation.
- R7. The control plane MUST support explicit host-to-guest and guest-to-host file transfer (single files or archived trees/diffs) so callers can inject inputs and retrieve outputs without host directory mounts.
- R8. The shared-memory polling loop MUST use adaptive spin-then-park behavior, staying hot during bursty tool-call sequences and falling back to interrupt/eventfd sleep during LLM token waits so idle sandboxes consume near-zero host CPU.

**Pure-RAM Ephemeral Writable State**

- R9. MVP 1 sandboxes MUST boot from a shared read-only base image with all runtime filesystem mutations stored in guest RAM, requiring no host XFS/Btrfs filesystem features and ensuring R1–R3 checkpoint, fork, and rollback revert live process state and filesystem edits atomically.
- R10. Stopping or removing a sandbox MUST release its VMM process, private dirty memory, and ephemeral filesystem state completely without leaving orphaned processes or leaked memory handles.

**Out-of-the-Box Local Product Surface**

- R11. The product MUST expose a single local daemon managing warm baseline checkpoints, shared read-only memory handles, sandbox state machine (`STARTING`, `READY`, `RUNNING`, `STOPPING`, `STOPPED`, `FAILED`), and child `1:1` VMM processes over a local Unix domain socket gRPC API with server reflection enabled.
- R12. The gRPC API schema MUST be designed as additive-only from MVP 1 so MVP 2/3 capabilities (networking, PTY, declarative project baselines, CoW workspace mounts, templates) extend the same service without breaking MVP 1 clients.
- R13. A unified CLI MUST wrap the local daemon with human-readable and `--json` output covering `daemon`, `doctor`, `mcp`, and `sandbox` verbs (`create`, `run`, `checkpoint`, `fork`, `rollback`, `cp`, `ls`, `rm`).
- R14. The CLI MUST provide a built-in stdio MCP server subcommand (`mcp`) that maps directly onto the local daemon's UDS gRPC API as a thin pass-through so existing coding agents can invoke sandbox create, run, checkpoint, fork, rollback, and file copy tools without custom glue.
- R15. The product MUST ship or self-bootstrap a minimal offline Linux kernel and read-only base rootfs containing the static Rust guest agent, and provide a `doctor` command plus `GetCapabilities` RPC that validates host prerequisites (including `/dev/kvm` access) and fails fast with `FAILED_PRECONDITION` and actionable remediation when unmet.

### Key Flows

```mermaid
flowchart TB
  Client["Host Agent / CLI / stdio MCP"] -->|"UDS gRPC (reflection)"| Daemon["Local Sandbox Daemon (Warm Baselines + CoW Handles)"]
  Daemon -->|"capture C0"| Base["Warm Baseline C0 (Shared RO Memory + VM State)"]
  Base -->|"1-level Fork (MAP_PRIVATE)"| VMM1["Firecracker VMM (Sandbox A)"]
  Base -->|"1-level Fork (MAP_PRIVATE)"| VMM2["Firecracker VMM (Sandbox B)"]
  VMM1 <-->|"SHM Ring + Arena (no vsock)"| GA1["Guest Agent PID 1 (RAM overlay)"]
  VMM2 <-->|"SHM Ring + Arena (no vsock)"| GA2["Guest Agent PID 1 (RAM overlay)"]
  VMM1 -.->|"in-place MADV_DONTNEED rollback"| Base
```

- F1. **First-Run Out-of-the-Box Readiness**
  **Trigger:** A3 installs the binary on a Linux host and runs `doctor`, `daemon start`, and `sandbox create`.
  **Steps:** `doctor` verifies `/dev/kvm` availability, kernel compatibility, and local offline assets (kernel + read-only base image with guest agent). On `sandbox create`, the daemon boots a sandbox, waits until the guest agent answers on the shared-memory channel, and transitions the sandbox to `READY`.
  **Outcome:** A `READY` sandbox ID is returned and immediately accepts `run` and `cp` commands without manual kernel/rootfs/socket configuration.
  **Covers R5, R9, R11, R13, R15.**

- F2. **Warm Baseline Capture and Parallel Best-of-N Fork**
  **Trigger:** A1 or A2 prepares a sandbox (copying in code, warming build state, or starting a local test service) and wants to evaluate N competing patches concurrently.
  **Steps:** Caller runs `checkpoint` to capture warm baseline `C0`, invokes `fork` N times from `C0` to materialize isolated sibling sandboxes sharing `C0` read-only memory pages, runs distinct patches and tests concurrently over each sandbox's shared-memory channel, exports the winning branch's diff/artifacts via `cp`, and removes losing sandboxes.
  **Outcome:** All N sandboxes execute isolated in parallel without cold-booting, reconnecting `vsock`, or cloning host disks; winning outputs land on the host and discarded sandboxes reclaim memory cleanly.
  **Covers R1, R2, R4, R5, R6, R7, R9, R10, R11, R13, R14.**

- F3. **Sub-Millisecond In-Place Rollback of Stateful Trial Environment**
  **Trigger:** A1 or A2 mutates files or stateful in-VM services inside a sandbox forked from `C0` during a test attempt and wants to retry cleanly from `C0`.
  **Steps:** Caller invokes `rollback` on the existing sandbox ID. The VMM pauses vCPUs, discards private dirty guest memory pages back to `C0`, restores `C0` vCPU/device state and shared-memory ring indices, resumes vCPUs, and immediately accepts the next `run` call on the same sandbox.
  **Outcome:** Both live guest processes/services and in-RAM filesystem edits revert atomically to `C0` inside the same VMM process without process respawn, service restart, or control-plane reconnection.
  **Covers R1, R3, R5, R6, R8, R9, R11.**

### Acceptance Examples

- AE1. **Given** a host without `/dev/kvm`, **when** A3 runs `doctor` or A1 calls `Create` / `GetCapabilities`, **then** the system returns `FAILED_PRECONDITION` naming the missing `/dev/kvm` prerequisite and does not spawn a hung VMM process. **Covers R15.**
- AE2. **Given** a sandbox forked from warm baseline `C0` where `/workspace/foo.txt` contains `v1` and a pre-warmed local daemon is running inside the guest, **when** a command overwrites `/workspace/foo.txt` with `v2`, mutates the daemon's state, and leaves an extra background process running, and the caller invokes `rollback`, **then** the next `run` command observes `/workspace/foo.txt` equals `v1`, the pre-warmed daemon is back in its `C0` state, the extra process is gone, and execution succeeds over the existing shared-memory channel without reconnect error. **Covers R1, R3, R5, R9.**
- AE3. **Given** two sibling sandboxes forked from warm baseline `C0`, **when** Sandbox A writes `/tmp/branch_a` and Sandbox B attempts to read `/tmp/branch_a` or exhaust Sandbox B's memory, **then** Sandbox B cannot see `/tmp/branch_a` and Sandbox A remains unaffected. **Covers R2, R4, R9.**
- AE4. **Given** a `READY` sandbox idle for 5 seconds between tool calls (simulating an LLM token wait), **when** host CPU usage of the VMM and guest is measured, **then** the adaptive spin-then-park control plane has exited busy-spinning and idle CPU drops near zero while the next command wakes and executes cleanly. **Covers R8.**
- AE5. **Given** an existing host coding agent (such as Claude Code or Codex) configured with `pumice mcp`, **when** the agent calls `sandbox_create`, `sandbox_run`, `sandbox_checkpoint`, `sandbox_fork`, `sandbox_rollback`, and `sandbox_cp`, **then** every tool runs against the local daemon over UDS gRPC and returns structured results without custom wrapper scripts. **Covers R11, R13, R14.**

### Key Decisions

- **Single-host focus over multi-node distributed storage:** Optimize exclusively for single-host KVM latency rather than cross-node migration or distributed FUSE storage such as JuiceFS, which adds 160ms–2s+ latency penalties. (session-settled: user-directed — chosen over JuiceFS-backed multi-node cluster storage: preserve single-host millisecond fork and rollback latency)
- **Firecracker customization (`1:1` VMM-per-VM) over greenfield VMM or containers:** Build on Firecracker while preserving its `1:1` VMM-to-microVM hardware isolation boundary rather than writing a new VMM from scratch, adopting Cloud Hypervisor, or weakening isolation to containers. (session-settled: user-directed — chosen over greenfield VMM and container runtimes: retain hardware isolation and Firecracker's minimal KVM/snapshot codebase while focusing engineering on agent bottlenecks)
- **Single-level Warm Base Fork + In-Place Rollback over arbitrary-depth N-level memory DAG in MVP 1:** Focus MVP 1 on 1-level shared-memory concurrent forking from warm baselines (`C0`) plus same-process dirty-page rollback back to `C0` (governs R1–R3), deferring multi-level source-code branching to the filesystem/LayerFS workspace layer in MVP 3 rather than building stacked multi-level VM memory page chains. (session-settled: user-approved — chosen over arbitrary-depth multi-level memory Tree-Fork DAG: captures 90%+ of real local coding-agent, best-of-N, and stateful-service reset value while cutting the highest-risk memory overlay complexity from MVP 1)
- **MVP 1 vertical slice = Warm Base Fork / In-Place Rollback + Shared-Memory Control Plane:** Deliver the core latency moat and reconnect-free execution first rather than starting with networking or large-repo mounts, deferring zero-TAP networking to MVP 2 and repo-centric workspace mounts to MVP 3. (session-settled: user-approved — chosen over networking-first or workspace-mount-first slices: validate core fork and rollback latency targets before adding outer subsystems)
- **Pure-RAM ephemeral writable layer for MVP 1:** Store all MVP 1 guest filesystem mutations in guest RAM over a shared read-only base image so guest memory holds the entire mutable state (governs R1–R3, R9). (session-settled: user-approved — chosen over host XFS/Btrfs reflink `virtio-blk`: achieves atomic process-plus-filesystem rollback with zero host filesystem dependency and avoids duplicating MVP 3 workspace work)
- **ArcBox-inspired local product shell with Dev Container-inspired repo-centric roadmap:** Package the coordinator as an out-of-the-box local daemon, unified CLI (`--json`), UDS gRPC API with reflection, `doctor`/`GetCapabilities` diagnostics, and bundled offline base assets in MVP 1 (governs R11–R15), evolving toward declarative repo-anchored `C0` auto-warming with read-only host anchoring and explicit diff apply-back in MVP 3 without ever adopting unsafe bidirectional host bind-mounts. (session-settled: user-directed — chosen over an internal test harness or bidirectional Dev Container bind-mounts: delivers standalone usability from MVP 1 while preserving strict branch isolation and atomic rollback)
- **Out-of-Sandbox primary posture with MVP 2 In-Sandbox compatibility:** Treat host-side agent orchestration driving isolated execution sandboxes as the first-class model in MVP 1 so LLM credentials stay off-guest and rollback never corrupts agent conversation state; layer In-Sandbox agent runners (`claude`/`codex`) onto MVP 2 once zero-TAP networking, host credential injection, and PTY land. (session-settled: user-approved — chosen over In-Sandbox-first or permanently Out-of-Sandbox-only: unlocks full warm-fork/rollback security and latency in MVP 1 while preserving a clean path to one-command In-Sandbox ergonomics)
- **Built-in stdio MCP pass-through in MVP 1:** Ship `pumice mcp` as a thin pass-through over the same UDS gRPC API alongside the CLI so existing host coding agents can adopt the sandbox immediately without waiting for multi-language SDKs (governs R14). (session-settled: user-approved — chosen over CLI/gRPC-only MVP 1: enables immediate dogfooding inside Claude Code, Codex, and AGY with minimal carrying cost)

### Success Criteria

Measured on a Linux host with native `/dev/kvm` (verified available on `dev-firebat`, Intel VT-x, `KVM_GET_API_VERSION=12`) using the bundled minimal offline base image:

- Warm Base Fork-to-first-exec latency (`fork` from a warm baseline `C0` to first command exit returned over the shared-memory control plane): **p50 < 5ms**.
- Same-process in-place rollback latency (`rollback` back to `C0` followed by next command execution): **p50 < 1ms** for typical trial dirty working sets (tens of MiB).
- Shared-memory control-plane RPC round-trip latency (minimal no-op / echo execution on a warm sandbox): **p50 < 50µs**.
- Idle host CPU overhead per `READY` sandbox after the adaptive spin window expires during LLM token waits: **< 0.1% of one vCPU** (near-zero steady state).
- Concurrency and isolation proof: at least **16 concurrent sibling sandboxes** forked from a shared warm baseline `C0` run commands in parallel without cross-sandbox state leakage or host memory duplication of untouched base pages.
- End-to-end dogfood proof: an existing coding agent connects via `pumice mcp` and completes a create → copy-in → checkpoint (`C0`) → fork/trial edit → rollback → retry → copy-out loop with zero manual Firecracker setup.

### Scope Boundaries

**Deferred for later (MVP 2 / MVP 3)**

- Zero-TAP user-space networking over `virtio-net`, DNS/SNI allowlisting, SSRF prevention, and host-side transparent credential/API-key injection proxy (MVP 2).
- Interactive PTY / TTY streaming, `sandbox expose` port forwarding, and one-command In-Sandbox coding agent wrappers such as `claude` / `codex` runners (MVP 2).
- Dev Container-inspired declarative project config (high-value `devcontainer.json` subset such as `image`, `postCreateCommand`, `env`, `forwardPorts` auto-building project `C0` checkpoints), OCI/Docker image import to read-only base rootfs, large-repo zero-copy / LayerFS CoW multi-branch workspaces with read-only host anchoring and explicit diff apply-back, and first-class Python/TypeScript/Rust SDK packages (MVP 3).
- Arbitrary-depth N-level incremental VM memory DAGs (deferred indefinitely unless high-frequency RL/MCTS workloads later prove filesystem-layer branching plus 1-level warm memory baselines insufficient).
- Agent-specific native tool interception hooks (such as Claude Code `PreToolUse` bash hijacking); in MVP 1, `pumice mcp` adds sandbox tools alongside an agent's native host tools rather than intercepting them.
- Multi-VM host-side `jailer` hardening profiles beyond Firecracker's standard process isolation (can tighten during MVP 2 production hardening if not required for MVP 1 functional isolation).

**Outside this product's identity**

- Multi-node cluster scheduling, cross-host live/warm VM migration, or distributed FUSE/object-storage backends (such as JuiceFS, MinIO/S3, or Redis/TiKV metadata engines).
- Docker-compatible container engine, Docker Compose / DinD compatibility, full `devcontainer.json` Features/UID-remapping emulation, Kubernetes runtime, general-purpose persistent desktop Linux VMs, macOS guest VMs, or a Desktop GUI application.
- Bidirectional host-directory bind-mounts that allow untrusted sandbox code to mutate host repositories directly or break atomic rollback.
- Full `systemd` guest init or SSH daemon inside MVP 1 sandboxes.

### Dependencies and Assumptions

- **Target host platform:** Linux `x86_64` with `/dev/kvm` access (host `dev-firebat` is verified ready with Intel VT-x, `KVM_GET_API_VERSION=12`, `KVM_CREATE_VM=OK`, 16 cores, 78 GiB RAM). `aarch64` support is not required for MVP 1.
- **Offline base image sizing:** Because MVP 1 stores runtime writes in guest RAM (R9), workloads are assumed to fit within configured guest RAM (default 512 MiB–2 GiB) until MVP 3 workspace mounts land.
- **Upstream Firecracker base:** Development builds on the local `firecracker-microvm/firecracker` repository (`main` @ `454a9e84e`) as the VMM foundation.
- **Single-user local trust model:** Following ArcBox's local daemon posture, the UDS gRPC socket relies on Unix socket file permissions without TCP listeners or multi-user authentication in MVP 1.

### Outstanding Questions

**Resolve Before Planning**

- None.

**Deferred to Planning**

- Exact shared-memory transport mechanism between customized Firecracker VMM and Guest Agent (for example, a dedicated custom virtio-mmio / `virtio-shm` device vs. reserved guest physical memory window + `ioeventfd`/`irqfd`, and how ring indices serialize across checkpoint, fork, and rollback).
- Exact warm-baseline memory prefetch and dirty-page discard flow (how `C0` memory backing file / `memfd` is pre-faulted or record-and-replayed into EPT to hit `<5ms` fork-to-first-exec, and how KVM dirty bitmap + `MADV_DONTNEED` resets guest RAM + vCPU/device state cleanly in place under `<1ms`).
- Exact guest kernel configuration and minimal offline rootfs build/distribution pipeline (how `doctor` / first-run bootstraps or builds the kernel + static guest-agent initramfs/EROFS base image cleanly inside this repo).
- Product binary/CLI naming and workspace crate layout (how the daemon, CLI/MCP binary, proto definitions, guest agent, and Firecracker VMM fork coexist in Cargo workspace structure).
- Checkpoint readiness policy: whether MVP 1 restricts `checkpoint` to `READY` sandboxes (matching ArcBox's clean quiesced model) or also supports pausing an active `RUNNING` command mid-execution.

### Sources and Research

- Verified Firecracker memory mapping and dirty-page discard behavior: `src/vmm/src/vstate/memory.rs:1121-1134` (`MAP_PRIVATE` file-backed snapshot restore) and `src/vmm/src/vstate/memory.rs:774-778,813-817` (explicitly noting that `MADV_DONTNEED` on `MAP_PRIVATE` snapshot mappings drops private dirty pages and reverts reads to the backing snapshot file—directly enabling sub-ms in-place rollback back to a warm baseline `C0`).
- Verified Firecracker snapshot and KVM dirty tracking baseline: `src/vmm/src/vmm_config/snapshot.rs:16-21` (`SnapshotType::Full` / `Diff`), `src/vmm/src/persist.rs:176-212,424-506` (`create_snapshot` / `restore_from_snapshot`), `src/vmm/src/vstate/vm.rs:613-626,665-711` (`merge_slot_kvm_dirty_logs` and `snapshot_memory_to_path`), and `src/vmm/src/rpc_interface.rs:97-100` (confirming `LoadSnapshot` is restricted to unbooted VMs with no existing in-place rollback API).
- Verified Firecracker `vsock` restore limitation: `src/vmm/src/devices/virtio/vsock/device.rs:255-257,436-458,479-487` and `src/vmm/src/devices/virtio/vsock/persist.rs:32-36` (sending `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` on save/restore, forcing active stream teardown and client reconnect).
- Verified Firecracker virtio device inventory and `1:1` process model: `src/vmm/src/devices/virtio/device.rs:65-73` and `src/vmm/src/devices/virtio/mod.rs:15-31` (confirming no existing shared-memory RPC or guest-agent exec channel); `docs/design.md:71-76` and `src/firecracker/src/main.rs:107-175` (confirming `1:1` VMM-to-VM architecture with no built-in multi-VM baseline/fork coordinator).
- External product-shape reference: `https://github.com/arcboxlabs/arcbox` (`README.md`, `docs/agent-sandbox.md`, `docs/sandbox-api.md`) — referenced for single-daemon + unified CLI + UDS gRPC with reflection + `GetCapabilities`/`FAILED_PRECONDITION` diagnostics + explicit sandbox state machine ergonomics.
- Local KVM verification on `dev-firebat` (CT 102 on PVE node `pve`): Intel VT-x `/dev/kvm` passthrough verified (`KVM_GET_API_VERSION=12`, `KVM_CREATE_VM=OK`), enabling real Firecracker microVM testing and latency benchmarking directly on this host.

---

## Technical Plan

### 1. Settled Technical Decisions (Resolving `Deferred to Planning` & Spec Flow Findings)

All items previously listed under **Deferred to Planning**, plus high-severity gaps uncovered during codebase-grounded Spec Flow analysis, are settled as follows:

| Area | Decision | Rationale & Grounding |
| --- | --- | --- |
| **Product binaries & Cargo layout** | CLI: `pumice`; local daemon: `pumiced`; guest PID 1: `pumice-agent`. Added as Cargo workspace crates under `src/`: `src/pumice-proto`, `src/pumice-agent`, `src/pumice-daemon`, `src/pumice-cli`, alongside customized `src/vmm`, `src/firecracker`, `src/api_server`. | Avoids generic binary name collisions (`sandbox`), keeps `pumice-agent` statically linkable (`x86_64-unknown-linux-musl`) with zero `tonic`/`tokio` bloat, and preserves Firecracker's existing workspace conventions (`Cargo.toml`). |
| **Control-plane transport** | New `VirtioConsole` device (`VirtioDeviceType::Console = 3`, `VIRTIO_CONSOLE_F_MULTIPORT`) with **2 raw non-console ports** (`is_console = 0`): Port 0 (`/dev/vport0p0`, control) and Port 1 (`/dev/vport0p1`, data/streams), paired with a host-side adaptive spin-then-park loop and per-VM binary control UDS (`ctrl.sock`). | Standard Linux `virtio_console` keeps port FDs open across snapshot/restore with zero `vsock` `TRANSPORT_RESET_EVENT` teardown, zero TTY overhead, and separates control messages (`Cancel`, `Ping`, `ExecExit`) from high-throughput `stdout`/`stderr`/`cp` streams to prevent backpressure deadlocks. |
| **Latency SLA calibration** | Split R5/R8/Success Criteria control-plane latency into: (a) **Control-plane ping/no-op RTT (`VMM ↔ guest-agent`)**: `p50 < 50µs`; (b) **Minimal process `exec` (`/bin/echo` end-to-end over UDS gRPC)**: `p50 < 2ms`. Keep **Warm Base Fork-to-first-exec** `p50 < 5ms` and **In-place rollback** `p50 < 1ms`. | Linux guest `fork+exec` alone costs ~300–800µs regardless of transport; separating transport RTT from process-spawn overhead gives an honest, measurable SLA for both layers. |
| **Rollback scope & concurrency semantics** | `rollback` is allowed in both **`READY`** and **`RUNNING`** states (if `RUNNING`, active `run` stream is aborted with gRPC `ABORTED` and the sandbox resets atomically to `C0` → `READY`). `rollback` is allowed **only on sandboxes forked from `C0`** (`MAP_PRIVATE` file-backed); invoking `rollback` on a cold-created (anonymous-RAM) sandbox returns `FAILED_PRECONDITION`. | Grounded in `src/vmm/src/vstate/memory.rs:774-778,811-817`: `MADV_DONTNEED` reverts to `C0` only on `MAP_PRIVATE` file mappings and zeroes anonymous mappings. Allowing rollback from `RUNNING` lets agents recover hung commands in a single call. |
| **Checkpoint readiness & management** | `checkpoint` is restricted to `READY` sandboxes (quiesced) and always produces a **flat standalone `Full` baseline** (supported on both cold-created and forked sandboxes). Expose `checkpoint ls` and `checkpoint rm` with daemon-side reference counting (rejecting `rm` with `FAILED_PRECONDITION` while active forked sandboxes reference `C0`). | Prevents torn in-flight command state, allows re-baselining a forked sandbox without introducing N-level memory chains, and avoids disk leaks from unmanaged checkpoints. |
| **RO rootfs backing device** | Lock **`virtio-pmem` RO** (`PmemConfig { root_device: true, read_only: true }`, `KVM_MEM_READONLY` + guest DAX, 2 MiB-aligned image) paired with `tmpfs` + `overlayfs` mounted by `pumice-agent` (PID 1). | Grounded in `src/vmm/src/devices/virtio/pmem/device.rs:300-335`: eliminates `virtio-blk`'s async `blk_worker` thread drain during rollback and avoids duplicating base rootfs pages in guest page cache across 16+ concurrent forks. |
| **Clock & entropy policy** | Enable `clock_realtime: true` on `KvmVm::restore_state` (plus `kvmclock_ctrl()` on resume) and re-seed `VmGenId` on every `fork` and `rollback` (marking the `VmGenId` guest page dirty). | Prevents stale timestamps from breaking build tools (`make`/`cargo`) after `cp` and ensures N parallel sibling sandboxes never share identical Linux CRNG state. |
| **Warm Base Fork `<5ms` strategy** | Maintain a small **`SpareVmmPool`** (default 2–4 pre-spawned idle `firecracker` processes ready at API UDS) inside `pumiced` + optional hot-page prefetch (`MADV_WILLNEED` / pre-fault of `C0` hot working set). | Removes `execve` + VMM startup latency (~3–8ms) from the `fork(C0)` critical path while keeping strict `1:1` Firecracker VMM isolation. |

---

### 2. System Architecture & End-to-End Dataflow

```mermaid
flowchart LR
  subgraph Host["Host (Linux x86_64 + /dev/kvm)"]
    CLI["pumice CLI / pumice mcp (stdio JSON-RPC)"]
    Daemon["pumiced (UDS gRPC + Reflection)"]
    Pool["SpareVmmPool (idle 1:1 Firecracker procs)"]
    Store["BaselineStore (C0: state.snap + mem.bin + manifest.json)"]

    subgraph VMM["Firecracker VMM Process (1:1 per Sandbox)"]
      API["API UDS (LoadSnapshot / CreateSnapshot / Rollback)"]
      ConsoleDev["VirtioConsole (2-port MMIO + Adaptive Spin-Park)"]
      KvmEngine["KvmVm + KvmVcpu + MADV_DONTNEED Rollback"]
      PmemDev["VirtioPmem RO (KVM_MEM_READONLY + DAX)"]
    end

    CLI <-->|"UDS gRPC (0700 dir)"| Daemon
    Daemon -.->|"pop idle VMM"| Pool
    Daemon <-->|"C0 immutable files"| Store
    Daemon -->|"HTTP/UDS control"| API
    Daemon <-->|"ctrl.sock (binary frames)"| ConsoleDev
  end

  subgraph Guest["MicroVM Guest (RAM-only writable state)"]
    GA["pumice-agent (PID 1, static musl)"]
    Overlay["overlayfs: lower=/dev/pmem0(RO,DAX) + upper=tmpfs(RAM)"]
    Procs["Isolated Child Process Groups (setpgid)"]

    ConsoleDev <-->|"Port 0 ctrl / Port 1 data (/dev/vport0p0,p1)"| GA
    PmemDev -.->|"RO DAX pages"| Overlay
    GA --> Overlay
    GA --> Procs
  end
```

#### Concurrency & Owner-Serialized Boundaries

- **Per-sandbox owner serialization (`SandboxActor` / per-sandbox async mutex in `pumiced`):** Lifecycle and mutating operations (`create`, `run`, `checkpoint`, `rollback`, `rm`) on a single `sandbox_id` serialize through that sandbox's state machine. Exception: `rollback` and `rm` may preempt an active `RUNNING` command by signalling the sandbox's cancellation channel, awaiting VMM pause/abort, and taking ownership of the transition.
- **Parallel cross-sandbox execution:** Different sandboxes execute completely in parallel across independent `1:1` Firecracker VMM processes, independent `ctrl.sock` connections, and shared read-only `C0` backing pages (`MAP_PRIVATE`).
- **Daemon process-lifecycle ownership:** `pumiced` acquires an exclusive `flock` on `<runtime_dir>/daemon.lock` before binding `daemon.sock` (never unlinking a live daemon's socket). Every child `firecracker` process is spawned with `PR_SET_PDEATHSIG(SIGKILL)` in `pre_exec` and monitored via a dedicated supervisor task (`waitpid`/`pidfd`) that captures the last 64 KiB of serial console output and marks the sandbox `FAILED` (aborting all in-flight RPCs) on unexpected VMM exit.

---

### 3. Component Design & Technical Invariants

#### 3.1 Same-Process In-Place Rollback Engine (`src/vmm`, `src/api_server`, `resources/seccomp`)

1. **Snapshot Cache on `LoadSnapshot`:**
   - When a sandbox boots via `LoadSnapshot` from a `C0` baseline (`MAP_PRIVATE` file-backed memory with `track_dirty_pages = true`), the `Vmm` retains an immutable in-memory copy of the loaded `MicrovmState` (`c0_baseline: Option<Arc<MicrovmState>>`). Subsequent rollbacks read zero bytes from disk and perform zero snapshot deserialization.
2. **Exact Rollback Sequence (`VmmAction::Rollback` / `PUT /vm/rollback`):**
   - **Precondition check:** Verify `c0_baseline.is_some()` and all guest memory regions are `MAP_PRIVATE` file-backed with dirty tracking enabled; otherwise return `VmmActionError::RollbackNotSupported`.
   - **Quiesce:** Pause all vCPUs (`VcpuEvent::Pause` → wait `VcpuResponse::Paused` from every vCPU) and suspend VMM `EventManager` device dispatch so no host-side queue handler mutates guest memory mid-reset.
   - **Commit host-side dirty pages (Invariant C2):** Call `vmm.device_manager.commit_dirty()` (`src/vmm/src/device_manager/mod.rs:462`), ensuring host-written pages from `VirtioConsole`, `VmGenId`, `Pmem`, `Entropy`, and virtio `used` rings are recorded in `GuestMemoryMmap`'s `AtomicBitmap`.
   - **Collect & discard dirty pages (Invariant C3):** Call `kvm_vm.take_dirty_bitmap()` (`src/vmm/src/vstate/vm.rs:613`), coalesce adjacent dirty 4 KiB pages into maximal contiguous ranges, and revert them to `C0`:
     - If coalesced extent count `<= MADV_EXTENT_THRESHOLD` (initially 256; tuned during Unit 0 spike), invoke `madvise(addr, len, MADV_DONTNEED)` per coalesced extent (benchmarking `process_madvise` as well).
     - If coalesced extent count `> MADV_EXTENT_THRESHOLD` (highly fragmented dirty set), issue a single full-region `madvise(MADV_DONTNEED)` per memory slot to bound syscall overhead and avoid EPT shootdown amplification.
     - Validate whether `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` (`KVM_CLEAR_DIRTY_LOG`) eliminates redundant write-protect passes on `dev-firebat` in Unit 0.
   - **Restore KVM VM & vCPU state in place:**
     - Call `kvm_vm.restore_state(&c0_state.vm_state, true)` (`src/vmm/src/arch/x86_64/vm.rs:137`) to restore `pit2`, `clock` (`KVM_CLOCK_REALTIME`), and `irqchip`.
     - Add `VcpuEvent::RestoreState(Box<VcpuState>)` and `VcpuResponse::RestoredState` in `src/vmm/src/vstate/vcpu.rs:530`. Each paused vCPU thread calls `KvmVcpu::restore_state_in_place(&state)` following the exact ioctl order in `src/vmm/src/arch/x86_64/vcpu.rs:740-810` (`set_mp_state` → `set_regs` → `set_sregs` → `set_xsave` → `set_xcrs` → `set_debug_regs` → `set_lapic` → `set_msrs` → `set_vcpu_events`), **explicitly skipping `set_cpuid2`** (immutable after first `KVM_RUN`; re-calling returns `EINVAL`).
     - For SMP (`vcpus.len() > 1`), re-run `synchronize_tsc_offsets(&vcpus)` (`src/vmm/src/builder.rs:479`).
   - **Reset stateful devices in place:**
     - Add a `reset_to_state(&mut self, ...)` path across `MmioTransport` (`interrupt_status`, `device_status`, `queue_select`, `features_select`, `acked_features`, `Queue` `next_avail`/`next_used`), `VirtioConsole` (restore all 6 queue indices, clear host RX/TX staging buffers, bump monotonic `epoch_id`), `Pmem`, `Entropy`, and legacy `Serial`/`i8042`.
     - Drain any pending non-blocking `EventFd`s (`queue_events`, `interrupt_evt`, `activate_event`) so pre-rollback notifications cannot inject phantom interrupts after resume.
   - **Fresh entropy & clock notify:**
     - Re-seed `VmGenId`: write a fresh 128-bit random ID via dirty-tracking `GuestMemoryMmap` write (so the next rollback also discards it cleanly) and trigger `vmgenid.do_post_restore()`.
     - Call `kvmclock_ctrl()` on vCPUs to prevent guest soft-lockup warnings after wall-clock jumps.
   - **Resume:** Send `VcpuEvent::Resume` to all vCPUs, re-enable device dispatch, and return `{ epoch_id, dirty_pages_discarded, rollback_us }` to `pumiced`.
3. **Seccomp Allowlist Updates (Invariant C1 — Never Disable Seccomp):**
   - Extend `resources/seccomp/x86_64-unknown-linux-musl.json` (and `gnu` equivalent):
     - **`vmm` thread:** permit `KVM_SET_PIT2`, `KVM_SET_CLOCK`, `KVM_SET_IRQCHIP` ioctls (and `process_madvise` only if adopted in Unit 0; `madvise` is already permitted at L251), plus `accept4`/`recvmsg`/`sendmsg` on the `VirtioConsole` host UDS if not already covered.
     - **`vcpu` thread:** permit `KVM_SET_MP_STATE`, `KVM_SET_REGS`, `KVM_SET_SREGS`, `KVM_SET_XSAVE`, `KVM_SET_XCRS`, `KVM_SET_DEBUGREGS`, `KVM_SET_LAPIC`, `KVM_SET_MSRS`, `KVM_SET_VCPU_EVENTS`, and `KVM_GET_DEVICE_ATTR` / `KVM_SET_DEVICE_ATTR` (scoped to `KVM_VCPU_TSC_CTRL`).
   - Every seccomp addition is pinned to exact ioctl request numbers and verified by an integration test running rollback with Firecracker's default seccomp enabled.

#### 3.2 Reconnect-Free `VirtioConsole` Multiport Control Plane (`src/vmm/src/devices/virtio/console/`)

- **Device identity & VirtIO spec compliance:**
  - Add `VirtioDeviceType::Console = 3` (`VIRTIO_ID_CONSOLE`) to `src/vmm/src/devices/virtio/device.rs:65`.
  - Feature bits: `(1 << VIRTIO_F_VERSION_1) | (1 << VIRTIO_CONSOLE_F_MULTIPORT)`.
  - Config space: `cols = 0, rows = 0, max_nr_ports = 2, emerg_wr = 0`.
  - Virtqueues (6 total, standard Linux `drivers/char/virtio_console.c` multiport layout):
    - `q0`/`q1`: Port 0 RX/TX (`/dev/vport0p0` — **Control Port**: `Ping`, `AgentReady`, `ExecStart`, `ExecCancel`, `ExecExit`, `CopyStart`, `CopyAck`, `Error`)
    - `q2`/`q3`: Control RX/TX (VirtIO multiport discovery: `VIRTIO_CONSOLE_DEVICE_READY`, `PORT_ADD`, `PORT_READY`, `PORT_OPEN`, `PORT_NAME` naming `"pumice.ctrl"` and `"pumice.data"`, with `CONSOLE_PORT` never asserted so Linux skips TTY/line discipline)
    - `q4`/`q5`: Port 1 RX/TX (`/dev/vport0p1` — **Data Port**: streaming `ExecStdout`, `ExecStderr`, `CopyChunk` with credit-based flow control)
- **Dirty-page tracking invariant:** All host writes into guest RX buffers and `used` rings use `GuestMemoryMmap`'s dirty-tracking slice writers, and `VirtioConsole::commit_dirty()` calls `queue.commit_dirty()` on all 6 queues.
- **Adaptive spin-then-park loop (R8):**
  - When a request is active or within `spin_window_us` (default `200µs`) of the last frame, the console handler polls TX `avail.idx` and `ctrl.sock` non-blockingly while keeping guest kick notifications suppressed (`VRING_AVAIL_F_NO_INTERRUPT` / `EVENT_IDX`) to minimize VMEXITs and achieve `<50µs` ping RTT.
  - After `spin_window_us` of silence (e.g., during LLM token generation), it clears interrupt suppression, performs a memory barrier + final `avail.idx` check (closing the lost-wakeup race), and parks on `epoll(queue_events, ctrl_sock_fd)` → `<0.1%` host CPU per idle sandbox.
- **Binary framing & untrusted guest defense (`src/pumice-proto/src/wire.rs`):**
  - Header (28 bytes, little-endian): `magic (u16 = 0x504D) | version (u8 = 1) | msg_type (u8) | flags (u16) | reserved (u16) | epoch_id (u64) | req_id (u64) | payload_len (u32)`.
  - Hard cap: `MAX_FRAME_PAYLOAD = 256 KiB`. The VMM copies the 28-byte header out of guest RAM into a stack buffer before validating `magic`/`payload_len` (zero TOCTOU). Invalid frames fail the request cleanly without panicking the VMM.
  - **Epoch isolation:** On every `fork` or `rollback`, the VMM increments `epoch_id` (or accepts the new epoch from `pumiced`). Any stale frame arriving from pre-rollback guest state with an older `epoch_id` is discarded at the VMM boundary.

#### 3.3 Guest Agent PID 1 (`src/pumice-agent`) & Offline Base Assets (`tools/pumice-assets/`)

- **Static musl PID 1 (`pumice-agent`):**
  - Target: `x86_64-unknown-linux-musl`, single-threaded `epoll` loop + `signalfd(SIGCHLD)` (zero `tokio` overhead, tiny binary `<2 MiB`, sub-20ms userspace init).
  - **Boot sequence:**
    1. Mount `devtmpfs` on `/dev`, `proc` on `/proc`, `sysfs` on `/sys`, `devpts` on `/dev/pts`.
    2. Mount `tmpfs` (`size=75%`) on `/mnt/rw`, create `/mnt/rw/{upper,work}` and `/mnt/merged`.
    3. Mount `overlayfs` (`lowerdir=/,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work`) on `/mnt/merged`, move `/dev`, `/proc`, `/sys` into `/mnt/merged`, and `pivot_root` / `switch_root` cleanly so `/` is the RAM-backed overlay over the RO DAX `/dev/pmem0` lower layer.
    4. Open `/dev/vport0p0` (`pumice.ctrl`) and `/dev/vport0p1` (`pumice.data`) in non-blocking mode, send `AgentReady { protocol_version, pid: 1 }`, and enter the `epoll` loop.
  - **Process & zombie semantics:**
    - Reap all exited children via `waitpid(-1, WNOHANG)` on `SIGCHLD` so orphaned descendants never leak PIDs.
    - Spawn each `ExecStart` command in its own process group (`setpgid(0, 0)`), with `stdout`/`stderr` pipes drained to Port 1 (`pumice.data`).
    - On normal exit of the main child process, drain remaining buffered pipe bytes with a short grace timeout (e.g. 50ms) and return `ExecExit` **without** killing surviving detached background daemons (so F2/F3 pre-warmed databases/servers persist into `C0`).
    - On `ExecCancel` or command timeout, send `SIGKILL` to `-pgid` (`kill(-pgid, SIGKILL)`) and confirm reaping before returning `ExecExit { cancelled/timed_out }`.
  - **File transfer (`CopyToSandbox` / `CopyFromSandbox`):**
    - Supports single regular files and gzip/raw tar archives streamed over Port 1 (`pumice.data`) with explicit flow-control credits.
    - On host extraction (`CopyFromSandbox`), `pumiced` strictly validates every tar entry: rejects `..` components, leading `/`, device/FIFO/hardlink entries, symlinks resolving outside the host destination root, and enforces configurable max file count & total byte limits (Invariant I7).
- **Offline Kernel & RO Rootfs Pipeline:**
  - Reproducible script `tools/pumice-assets/build-assets.sh` produces:
    - `vmlinux`: Linux 6.1+ `x86_64` kernel built from Firecracker's CI microVM config with verified mandatory flags: `CONFIG_VIRTIO_MMIO=y`, `CONFIG_VIRTIO_CONSOLE=y`, `CONFIG_VIRTIO_PMEM=y`, `CONFIG_LIBNVDIMM=y`, `CONFIG_DAX=y`, `CONFIG_FS_DAX=y`, `CONFIG_OVERLAY_FS=y`, `CONFIG_TMPFS=y`, `CONFIG_TMPFS_POSIX_ACL=y`, `CONFIG_TMPFS_XATTR=y`, `CONFIG_DEVTMPFS=y`, `CONFIG_HW_RANDOM_VIRTIO=y`, `CONFIG_ACPI=y`.
    - `rootfs.ext4`: minimal read-only ext4 image (Alpine/busybox + `coreutils`, `diffutils`, `patch`, `tar`, `gzip`, `git`, plus `/sbin/pumice-agent`) padded to an exact multiple of `2 MiB` (`Pmem::ALIGNMENT`).
    - `manifest.json`: asset version, kernel cmdline (`console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet`), and SHA-256 digests.
  - Asset resolution order: `$PUMICE_ASSETS_DIR` → `$XDG_DATA_HOME/pumice/assets/default` → `~/.local/share/pumice/assets/default`. `pumice doctor` verifies every digest and prerequisite before runtime use.

#### 3.4 Daemon State Machine, UDS gRPC API, CLI, & Stdio MCP

- **Sandbox State Machine (`pumiced`):**

| Current State | Allowed Operations | Next State | Disallowed / Error |
| --- | --- | --- | --- |
| `STARTING` | `rm` (preempt), VMM ready, VMM crash | `STOPPING`, `READY`, `FAILED` | `run`/`checkpoint`/`rollback`/`cp` → `FAILED_PRECONDITION` |
| `READY` | `run`, `cp`, `checkpoint`, `rollback` (forked only), `rm` | `RUNNING`, `READY`, `CHECKPOINTING`, `ROLLING_BACK`, `STOPPING` | `rollback` on cold sandbox → `FAILED_PRECONDITION` |
| `RUNNING` | `cancel`, `rollback` (forked only; aborts run), `rm` (aborts run), cmd exit | `READY`, `ROLLING_BACK`, `STOPPING`, `READY` | concurrent `run`/`checkpoint`/`cp` → `FAILED_PRECONDITION` |
| `CHECKPOINTING` | complete, fail | `READY`, `FAILED` | any mutating op → `FAILED_PRECONDITION` |
| `ROLLING_BACK` | complete, fail | `READY`, `FAILED` | any mutating op → `FAILED_PRECONDITION` |
| `STOPPING` | reaped | `STOPPED` (removed from active table) | all ops → `FAILED_PRECONDITION` |
| `FAILED` | `rm`, `get`/`ls` (exposes exit reason + serial tail) | `STOPPED` | `run`/`checkpoint`/`rollback`/`cp` → `FAILED_PRECONDITION` |

- **Additive-Only gRPC Schema (`proto/pumice/v1/sandbox.proto`):**
  - Served over UDS (`$XDG_RUNTIME_DIR/pumice/daemon.sock`, fallback `/tmp/pumice-<euid>/daemon.sock`, dir mode `0700`, socket mode `0600`) with `tonic-reflection` (`grpc.reflection.v1`) enabled.
  - RPCs: `GetCapabilities`, `CreateSandbox`, `GetSandbox`, `ListSandboxes`, `RemoveSandbox`, `RunCommand` (server-streaming), `CopyToSandbox` (client-streaming), `CopyFromSandbox` (server-streaming), `CreateCheckpoint`, `ListCheckpoints`, `RemoveCheckpoint`, `ForkSandbox`, `RollbackSandbox`.
  - Forward-compatibility reservations: reserve field ranges and optional sub-messages (`NetworkConfig`, `WorkspaceConfig`, `PtyConfig`) on `CreateSandboxRequest`/`RunCommandRequest` so MVP 2/3 extend the same service without breaking MVP 1 clients.
- **Unified CLI (`pumice`) & Built-in Stdio MCP (`pumice mcp`):**
  - Subcommands:
    - `pumice daemon start|stop|status`
    - `pumice doctor [--json]` (checks `/dev/kvm` RW + real `KVM_CREATE_VM` ioctl, `RLIMIT_NOFILE >= 4096`, `vm.max_map_count`, free RAM/disk, `firecracker` binary, offline asset SHA-256)
    - `pumice sandbox create|run|checkpoint|fork|rollback|cp|ls|rm [--json]` (plus ergonomic top-level aliases `pumice create|run|checkpoint|fork|rollback|cp|ls|rm`)
    - `pumice checkpoint ls|rm [--json]`
    - `pumice mcp [--auto-start-daemon]`
  - `--json` contract: single JSON object for unary verbs; NDJSON stream (`{"event":"stdout"|"stderr"|"exit", ...}`) for `sandbox run --json`. Pressing Ctrl+C (`SIGINT`) cancels the gRPC stream cleanly so `pumiced` sends `ExecCancel` and returns the sandbox to `READY`.
  - **MCP stdio contract (`pumice mcp`):**
    - Strict JSON-RPC 2.0 over `stdin`/`stdout`; **zero logs or banners ever written to `stdout`** (all diagnostics go to `stderr`/log file).
    - Tools: `sandbox_capabilities`, `sandbox_create`, `sandbox_run`, `sandbox_checkpoint`, `sandbox_fork`, `sandbox_rollback`, `sandbox_cp`, `sandbox_ls`, `sandbox_rm`, `checkpoint_ls`, `checkpoint_rm`.
    - `sandbox_run` enforces bounded text capture (default 64 KiB head+tail truncation with `truncated: true`, `total_bytes`, lossy UTF-8), default timeout `60s` (max `600s`), and cancellation propagation on MCP client cancel/disconnect.

---

### 4. Phased Implementation Units

#### Unit 0 — `dev-firebat` Feasibility & Latency Spike (De-Risk First)
- **Goal:** Empirically validate the three highest-risk KVM/kernel/latency assumptions before building the daemon/CLI stack.
- **Deliverables:**
  1. Build/verify the minimal `x86_64` kernel (`virtio-pmem` + `virtio_console` + `overlayfs`) and a 2 MiB-aligned RO rootfs booting a minimal PID 1 over Firecracker on `dev-firebat`.
  2. Prototype `VcpuEvent::RestoreState` (skipping `set_cpuid2`), `VmmAction::Rollback`, and the `KVM_SET_*` seccomp additions; verify rollback succeeds under default seccomp without `SIGSYS`.
  3. Microbenchmark `MADV_DONTNEED` coalesced extents vs. `process_madvise` vs. full-region fallback across 1 MiB, 16 MiB, and 40 MiB fragmented dirty sets, and verify `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` benefit.
- **Exit gate:** Measured in-place rollback `< 1ms` p50 under default seccomp on `dev-firebat` with guest RAM post-rollback SHA-256 invariance confirmed.

#### Unit 1 — Firecracker VMM Core: `VirtioConsole` Multiport + `VmmAction::Rollback` + Seccomp
- **Files:**
  - New: `src/vmm/src/devices/virtio/console/{mod.rs,device.rs,persist.rs,ipc.rs}`, `src/vmm/src/vmm_config/console.rs`, `src/api_server/src/request/{console.rs,rollback.rs}`.
  - Modified: `src/vmm/src/devices/virtio/{mod.rs,device.rs}`, `src/vmm/src/device_manager/{mod.rs,mmio.rs,persist.rs}`, `src/vmm/src/arch/x86_64/{vcpu.rs,vm.rs}`, `src/vmm/src/vstate/{vcpu.rs,vm.rs,memory.rs}`, `src/vmm/src/persist.rs`, `src/vmm/src/rpc_interface.rs`, `src/vmm/src/lib.rs`, `src/vmm/src/devices/acpi/vmgenid.rs`, `resources/seccomp/x86_64-unknown-linux-{musl,gnu}.json`.
- **Verification:**
  - Unit tests: `VirtioConsole` multiport handshake, `commit_dirty()` coverage on RX/used rings, oversized/malformed frame rejection, `MmioTransport` + `Queue` in-place reset.
  - KVM integration tests: snapshot → fork → dirty RAM + host RX writes → `PUT /vm/rollback` → full guest RAM SHA-256 matches `C0` (modulo fresh `VmGenId`), passing with default seccomp enabled.

#### Unit 2 — Shared Protocol (`src/pumice-proto`), Static Guest Agent (`src/pumice-agent`), & Asset Builder (`tools/pumice-assets/`)
- **Files:**
  - New: `proto/pumice/v1/sandbox.proto`, `src/pumice-proto/` (`Cargo.toml`, `build.rs`, `src/lib.rs`, `src/wire.rs`), `src/pumice-agent/` (`Cargo.toml`, `src/{main.rs,init.rs,exec.rs,copy.rs,transport.rs}`), `tools/pumice-assets/build-assets.sh`, `tools/pumice-assets/kernel.fragment`.
  - Modified: root `Cargo.toml` (workspace members/default-members).
- **Verification:**
  - Cold boot Firecracker with `vmlinux` + `rootfs.ext4` (`virtio-pmem` RO) → `AgentReady` received on `/dev/vport0p0`.
  - Functional tests: `Ping` RTT, `ExecStart` streaming stdout/stderr/exit code, `ExecCancel` during 100 MB/s stdout flood (proves Port 0 is never head-of-line blocked by Port 1), background service survival across `run` exit + `checkpoint` + `fork` + `rollback`, PID 1 zombie reaping, and `Copy` round-trip.

#### Unit 3 — Local Daemon (`src/pumice-daemon` → `pumiced`)
- **Files:**
  - New: `src/pumice-daemon/` (`Cargo.toml`, `src/{main.rs,server.rs,service.rs,sandbox.rs,vmm_proc.rs,spare_pool.rs,baseline.rs,console_client.rs,archive.rs,doctor.rs}`).
- **Verification:**
  - Unit tests: full state-machine transition matrix (including `RUNNING → ROLLING_BACK` aborting stream, cold sandbox rollback → `FAILED_PRECONDITION`, checkpoint refcount blocking `RemoveCheckpoint`), tar/archive path-traversal & symlink-escape rejection tests, `flock` double-start prevention.
  - KVM integration tests: `SpareVmmPool` warm fork, `PR_SET_PDEATHSIG` daemon-kill orphan cleanup, VMM `SIGKILL` crash → `FAILED` with serial log tail, 16 concurrent forked sandboxes running in parallel with isolated mutations and verified shared-page PSS savings (`/proc/<pid>/smaps_rollup`).

#### Unit 4 — Unified CLI & Stdio MCP (`src/pumice-cli` → `pumice`)
- **Files:**
  - New: `src/pumice-cli/` (`Cargo.toml`, `src/{main.rs,client.rs,output.rs,mcp.rs,commands/{mod.rs,daemon.rs,doctor.rs,sandbox.rs,checkpoint.rs}}`).
- **Verification:**
  - CLI tests: human & `--json` output contracts, NDJSON streaming for `sandbox run --json`, `SIGINT` cancellation test, `doctor` diagnostics on healthy host and simulated missing `/dev/kvm` or corrupted asset SHA-256.
  - MCP tests: stdio JSON-RPC harness verifying zero stdout contamination, all MVP 1 tools, output truncation (`truncated: true`), timeout/cancel propagation, and end-to-end agent dogfood workflow (`create → cp in → checkpoint → fork → run → rollback → retry → cp out → rm`).

#### Unit 5 — Automated Latency Benchmark & Acceptance Suite
- **Files:**
  - New: `tools/pumice-bench/` (or `tests/sandbox_e2e.rs` + benchmark binary).
- **Verification Matrix (on `dev-firebat`):**
  1. Control-plane ping RTT (`VMM ↔ guest-agent`): **p50 < 50µs** (plus reported full UDS gRPC ping RTT & minimal `exec` `< 2ms`).
  2. Warm Base Fork-to-first-exec (`fork(C0)` via `SpareVmmPool` → first command exit): **p50 < 5ms**.
  3. Same-process in-place rollback (1 MiB / 16 MiB / 40 MiB dirty working sets → next ping/exec): **p50 < 1ms**.
  4. Idle host CPU per `READY` sandbox after spin window: **< 0.1% of one vCPU** (measured over 10s via `/proc/<pid>/stat`).
  5. Concurrency & isolation: **16 concurrent sibling sandboxes** forked from `C0`, mutating overlapping file paths and running commands concurrently with zero cross-sandbox leakage and verified host RAM sharing.
  6. Dogfood loop: real MCP client session completing `AE1`–`AE7` end to end.

---

### 5. Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
| --- | --- | --- | --- |
| Fragmented `MADV_DONTNEED` syscall count pushes rollback above `1ms` | Medium | High | Validated first in Unit 0 spike; combine contiguous-extent coalescing with an automatic full-region `MADV_DONTNEED` fallback above `MADV_EXTENT_THRESHOLD` and benchmark `process_madvise` / `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2`. |
| First-exec after `fork(C0)` incurs minor EPT faults pushing fork-to-exec above `5ms` | Medium | High | Pre-spawned `SpareVmmPool` removes VMM launch cost; optionally record resident hot pages at `C0` (`mincore`) and issue `MADV_WILLNEED` / pre-fault on fork. |
| Subtle device/IRQ state left dirty after in-place rollback causes guest hangs | Medium | High | Explicit device reset contract (`MmioTransport`, `Queue`, `VirtioConsole`, `Pmem`, `Entropy`, `Serial`, `EventFd` drain) + automated guest RAM SHA-256 invariance and 1,000-cycle soak rollback test. |
| Host-side writes in `VirtioConsole` or `VmGenId` bypass KVM dirty log | Low (with discipline) | Critical | Enforce dirty-tracking `GuestMemoryMmap` write helpers + `commit_dirty()` and assert full RAM hash invariance in CI tests. |
| Guest kernel lacks DAX/`virtio-pmem` or `overlayfs` xattr support | Low | Medium | Reproducible `tools/pumice-assets/build-assets.sh` asserts every mandatory `CONFIG_*` symbol against the built `.config` before emitting `manifest.json`. |
| Untrusted guest sends malicious tar entries or oversized virtio frames | High (threat model) | High | Host-side strict tar validator (no traversal/symlink escape/special files/byte-count cap) + single-copy header validation & 256 KiB frame cap in `VirtioConsole`. |


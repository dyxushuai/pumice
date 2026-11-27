# Pumice Architecture & Roadmap: Path A (Base Engine) + Path B (Upper-Layer Extensions)

**Date**: 2026-11-27
**Branch**: `feat/pumice-mvp1` (local-only; mirrored to `/home/xus/code/github.com/dyxushuai/pumice`, not published to GitHub)
**Governing ADRs**:
- `docs/adr/0001-fork-rollback-engine-base-with-host-side-platform-extensions.md`
- `docs/adr/0002-offline-oci-import-no-runtime-oci.md`
- `docs/adr/0003-kernel-ro-cas-and-host-workspace-cas-no-guest-fuse.md`

---

## 1. Strategic Split

Pumice separates into two strictly layered planes so coding-agent platform features never compromise microVM fork/rollback performance or security invariants:

| Layer | Role | Hard Boundary Invariants |
| --- | --- | --- |
| **Path A — Base Engine** | Ultra-low-latency Linux/KVM fork & in-place rollback microVM runtime for RL rollouts, evals (SWE-bench), tree-search, and self-hosted executors | Runs under Firecracker's default production seccomp (`--no-seccomp` forbidden); flat RO DAX rootfs + in-guest `tmpfs` (`huge=always`); zero secrets in guest RAM/snapshots; `< 1 ms` VMM rollback hot path; zero FUSE or OCI runtime in guest |
| **Path B — Upper-Layer Extensions** | Self-hosted coding-agent platform built strictly host-side over Path A's additive UDS gRPC (`pumiced`) and control plane | All egress policy, secret injection, workspace/Git sync, and persistent CoW disks sit outside the guest and outside Path A's pure-RAM `< 1 ms` rollback path |

---

## 2. Path A — Base Engine Status & Roadmap

### MVP 1 (Completed & Live `/dev/kvm` Verified)

All 6 live `/dev/kvm` acceptance gates pass under Firecracker's default production musl seccomp policy (verified on Linux 7.0.14-30-pve, Intel VT-x, offline Linux 6.18.65 + 2 MiB-aligned RO `rootfs.ext4`):

| Gate | Target | Measured (`pumice-bench`, default seccomp) |
| --- | --- | --- |
| 1a. Control-plane ping RTT (`VMM <-> pumice-agent`) | `p50 < 50 µs` | `22.6–23.3 µs` |
| 1b. Minimal exec (`/bin/echo` over UDS gRPC) | `p50 < 2.0 ms` | `0.493–0.637 ms` |
| 2. Warm Base Fork-to-first-exec (`SpareVmmPool` + `C0`) | `p50 < 5.0 ms` | `3.436–3.444 ms` (fork-only `1.170–1.585 ms`) |
| 3. Same-process in-place rollback (`1 / 16 / 40 MiB` dirty) | `p50 < 1000 µs` | `557–697 / 652–978 / 723–915 µs` + RAM/FS/daemon invariance |
| 4. Idle host CPU per `READY` sandbox | `< 0.10%` of 1 vCPU | `0.0495–0.0540%` vCPU + post-idle wakeup verified |
| 5. 16 concurrent siblings + isolation + RAM sharing | 16 isolated, `PSS << RSS` | `PSS 10.4–10.8 MiB` / `RSS 47.0–47.5 MiB` (`0.22–0.23x`) |
| 6. Real `pumice mcp` stdio dogfood workflow | Zero non-JSON stdout, full loop | `13` JSON-RPC lines, `0` non-JSON, `10/10` steps ok |

Key engine primitives landed in MVP 1:
- **VMM (`src/vmm`, `src/firecracker`, `resources/seccomp`)**: `VirtioConsole` (`PUT /console`, reconnect-free rollback epoch sync, `console_override`), `PUT /vm/rollback` with split 2 MiB-aligned `anon_thp` vs file-backed KVM memslots, `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` (`KVM_CLEAR_DIRTY_LOG`), batched `process_madvise(PIDFD_SELF, MADV_DONTNEED)` allowlisted in production musl seccomp, overlapped vCPU state restore, and `mincore` + `KVM_PRE_FAULT_MEMORY` for resident DRAM + RO DAX pmem pages.
- **Guest Agent (`src/pumice-agent`)**: Static musl PID 1 with `overlayfs` (`tmpfs huge=always`), `CLONE_VM | CLONE_VFORK` process spawn, adaptive 150 µs Port 0 spin-then-park, bounded streaming exec and file copy.
- **Daemon & CLI (`src/pumice-daemon`, `src/pumice-cli`, `src/pumice-proto`)**: `SpareVmmPool` warm standby with pre-warmed `ctrl.sock` + pause, cached `KVM_CREATE_VM` + fast per-fork `KVM_GET_API_VERSION`, hybrid-CPU P-core affinity, Port 0/1 copy interleaving safety, `pumice doctor --json`, and strict zero-non-JSON stdout `pumice mcp` server.
- **Bench & Verification (`tools/pumice-bench`)**: Self-contained 6-gate live `/dev/kvm` benchmark & MCP dogfood harness (`--json` + table output).

### MVP 2 (Next — Path A Engine Priorities)

1. **Offline OCI Image Importer (`pumice image import`)** (ADR 0002):
   - Flatten OCI/Docker images offline into 2 MiB-aligned RO `ext4` (later `EROFS` with kernel-native deduplication per ADR 0003) with static `pumice-agent` PID 1 and `ENV`/`PATH`/`WORKDIR` metadata baked in.
   - Optional immediate warm-boot and `C0` baseline capture per image digest.
2. **Python SDK (`pumice-py`) for RL / Evals / Tree-Search**:
   - Async & sync thin gRPC client over `pumiced.sock` exposing `fork`, `run`, `rollback`, `checkpoint`, `copy_in`/`copy_out`, and batched sibling rollout helpers for SWE-bench and RL training loops.
3. **Multi-Level Tree Checkpoints & Forks**:
   - Extend single-level `C0 -> C1` to arbitrary DAG/tree checkpoints (`C0 -> C1 -> C2 -> ...`) with diff-only memory/metadata overlays and explicit garbage collection (`refcount` over parent snapshots).
   - Keep `p50` rollback latency strictly `< 1 ms` even under shared-host CPU contention by investigating deterministic `nokaslr` baseline layout and reducing host-to-VMM HTTP/gRPC overhead (`grpc_rollback_us` currently `2.2–3.1 ms` vs VMM `0.55–0.98 ms`).

---

## 3. Path B — Upper-Layer Extension Roadmap

All Path B components consume Path A's additive gRPC/proto fields (`network`, `workspace` placeholders already reserved in `proto/pumice/v1/sandbox.proto`) without modifying the `< 1 ms` rollback engine:

1. **Default-Deny Egress Proxy & Zero-Trust Secret Injection** (ADR 0001):
   - Host-side `vsock`/proxy or scoped `virtio-net` egress gateway with per-sandbox domain/CIDR allowlists (default-deny).
   - Opaque placeholder tokens inside guest env/files; host-side proxy injects real API keys / Git tokens strictly on allowlisted outbound TLS/HTTP requests so credentials never enter guest RAM or `C0`/`C1` snapshots.
2. **Incremental Git & Workspace CAS Sync** (ADR 0003):
   - Host-side content-addressed workspace tree with fast delta push/pull (`cp in` / `cp out` upgraded to content-hash diff streaming) for multi-branch agent runs, reviewable diffs, and atomic merge-back into host Git repositories.
3. **Optional Persistent CoW Disk Tier & Persistent Sessions**:
   - Separate block-level CoW workspace disk (`virtio-blk` over reflink/overlay/dm-thin) for multi-GB build caches (`target/`, `node_modules/`), explicitly opt-in so Path A's pure-RAM `< 1 ms` rollback tier remains untouched.
   - Interactive PTY streaming and long-lived named agent sessions managed in `pumiced`.

# Pumice v0.2 Roadmap: End-to-End Zero-Root Platform, First-Class EROFS & Developer Surface

**Date**: 2026-11-28
**Branch**: `feat/pumice-mvp1` (`HEAD` synced locally to `/home/xus/code/github.com/dyxushuai/pumice`, not pushed to GitHub)
**Governing ADRs**: `docs/adr/0001..0004`

---

## 1. Baseline Snapshot (`46bf82964`, Quiet-Host `/dev/kvm` Baseline)

All workspace crates (`pumice-proto` 8/8, `pumice-proxy` 40/40, `pumice-cas` 34/34, `pumice-cli` 40/40, `pumice-bench` 5/5, `pumice-daemon` 49/49 incl. live `/dev/kvm` `kvm_e2e` & `proxy_and_workspace_grpc`, `vmm` targeted 22/22, `pumice-py` 12/12 mock) pass cleanly.

Measured live on `/dev/kvm` under default production musl seccomp (`loadavg 0.20–0.35`, Linux `6.18.65`):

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

*(Note: `Fork-to-first-exec` and `40 MiB` rollback p50 sit slightly over the 5 ms / 1 ms targets even on an idle host at `46bf82964` and must be recovered back below budget via `pumiced` P-core affinity and hot-path profiling.)*

---

## 2. v0.2 Wave 1 (Completed)

1. **Track 1 — Zero-Root Guest→Host Proxy Tunnel (`VirtioConsole` Port 1 mux, ADR-0004)**:
   - Additive wire messages (`NetOpen`, `NetOpenAck`, `NetData`, `NetClose`) with `conn_id: u32`, bounded backpressure, and `epoch_id` isolation.
   - `pumice-agent`: configure `lo` (`127.0.0.1/8`), listen on `127.0.0.1:3128` inside its `epoll` loop, multiplex outbound proxy traffic over Port 1 with zero `tokio`.
   - `pumiced`: relay `NetOpen`/`NetData`/`NetClose` to the sandbox's registered `pumice-proxy` listener, fail closed when disabled/revoked, tear down all tunnels cleanly on rollback/remove/crash, and prove live on `/dev/kvm`.

2. **Track 2 — First-Class EROFS in `pumiced` & `pumice image import --fs erofs` + `pumiced` P-Core Affinity (ADR-0003)**:
   - Added `--rootfs-fs auto|ext4|erofs` to `pumiced` config/CLI, `doctor.rs` validation of `rootfs.erofs` alignment & DAX superblock (`CHUNKED_FILE` + uncompressed), and `baseline.rs`/`vmm_proc.rs` booting `rootfstype=erofs`.
   - Pinned `pumiced` to the hybrid-CPU non-LP-E P-core mask (matching Firecracker children, no-op on homogeneous hosts).
   - Added `--fs ext4|erofs` support to `pumice image import`.

3. **Track 3 — `pumice-py` Path B API, `pumice mcp` Workspace/Tree Tools & Developer Docs**:
   - Exposed `network`, `secret_placeholders`, and `workspace` (snapshot, branch, diff, push, pull, merge-back) APIs in `sdk/python/src/pumice/{client,aio,types}.py` + `pytest` coverage.
   - Exposed workspace (`pumice_workspace_*`) and checkpoint-tree tools in `src/pumice-cli/src/mcp_tools.rs` + integration tests (strict zero-non-JSON stdout hygiene).
   - Authored `PUMICE.md` and runnable examples under `examples/` (`rl_rollout_pool.py`, `coding_agent_workspace.py`).

---

## 3. v0.2 Wave 2 & Wave 3 (Completed)

1. **Wave 2 — HTTPS Upstream TLS / Opt-In MITM Secret Injection (`pumice-proxy`)**:
   - Implemented Mode 1 (plain HTTP → HTTPS upstream TLS upgrade) and Mode 2 (opt-in ephemeral root CA `CONNECT` MITM) with leaf cert caching, SNI/Host validation, and response scrubbing (`1e2c3485d`, `3d4671723`).
2. **Wave 2 — Gate 2 / Gate 3 Performance Recovery (`vmm`, `pumiced`)**:
   - Overlapped vCPU restore with parallel memory revert (`977121f87`, `1f88c656d`) to recover `Fork-to-first-exec` and `40 MiB` VMM rollback headroom.
3. **Wave 3 — Persistent CoW Workspace Disks (`pumice-disk`) & Interactive PTY Streaming**:
   - Implemented sparse `ext4` `virtio-blk` CoW disk engine (`FICLONE` snapshots, clones, and rollbacks) and bidirectional `RunInteractive` PTY streaming + resize across `pumice-proto`, `pumice-agent`, `pumiced`, `pumice-cli`, and `pumice-py` (`1c22f59d8`..`cc5a209a0`).

---

## 4. v0.3 Wave 1 & Wave 2 (Completed) & Next Steps

1. **Production Hygiene, Proxy Compression Hardening & ARM64 Asset Prep (v0.3 Wave 1, `23f3229e4`)**:
   - CI license hygiene in `deny.toml` (`CDLA-Permissive-2.0` for `webpki-roots`, `Zlib` for `foldhash`) so `cargo deny check advisories bans licenses` passes cleanly.
   - `pumice-proxy` response compression-scrubbing hardening across both plain HTTP/Mode 1 TLS upgrade and Mode 2 MITM: overrides `Accept-Encoding` to `identity` on secret-scrubbing hosts/requests so upstream `gzip`/`br` responses cannot bypass Aho-Corasick secret scrubbing, while preserving `Accept-Encoding` on non-secret pass-through requests.
   - Dual-FS `tools/pumice-assets/smoke-boot.sh` (`--rootfs-fs auto|ext4|erofs|both`) verified live on `/dev/kvm` for both `ext4` and `erofs`, plus `tools/pumice-assets/kernel-aarch64.fragment` and `--arch x86_64|aarch64` scaffolding in `tools/pumice-assets/build-assets.sh`.
2. **Multi-Image Deduplicated CAS Store & Image GC (v0.3 Wave 1, `5982371a6`, `3ba69880a`)**:
   - Shipped `ImageCasStore` in `src/pumice-cas/src/image_store.rs` providing 4 KiB content-addressed zstd chunk deduplication across imported `ext4` and `erofs` OCI images, per-image CAS manifests, atomic `--force` replacement, and orphan-pruning blob garbage collection.
   - Integrated CAS indexing and `pumice image ls|inspect|rm|gc` in `src/pumice-cli/src/image_build.rs` and `src/pumice-cli/src/commands/image.rs`.
3. **Named Persistent PTY Sessions & MITM `GIT_SSL_CAINFO` Hardening (v0.3 Wave 1/2, `e721e5fc4`, `f3e83c42b`, `ce3d2b9b8`, `7a0b077fd`)**:
   - Added named persistent PTY sessions (`session_id`, `detach_on_disconnect`, `replay_bytes`, bounded scrollback ring buffer, single-axis attach resize, `ListPtySessions`, `ClosePtySession`) across `pumice-proto`, `pumice-daemon` (`src/pumice-daemon/src/pty_session.rs`), `pumice-cli` (`sandbox run --session`, `attach`, `sessions`, `close-session`), and `pumice-py` (`attach_pty`, `list_pty_sessions`, `close_pty_session`).
   - Added `GIT_SSL_CAINFO` alongside standard TLS CA environment variables in `pumice-daemon` when Mode 2 MITM is enabled (`e721e5fc4`).
4. **v0.3 Wave 2 — Production Reliability, Hot-Reload, Governance & Interface Parity (Completed)**:
   - **MCP Tools, Live Subprocess CLI E2E & Docs Sync** (`b7ca45fe0`, `2546e255e`, `28afad76e`): Exposed `pumice_image_list`, `pumice_image_inspect`, `pumice_image_rm`, `pumice_image_gc`, `pumice_pty_session_list`, and `pumice_pty_session_close` in `src/pumice-cli/src/mcp_tools.rs` with strict object/key/session validation, stdio JSON-RPC integration coverage (`src/pumice-cli/tests/mcp_integration.rs`), and live `/dev/kvm` subprocess CLI E2E tests (`src/pumice-cli/tests/live_cli_e2e.rs`) spawning real `pumiced`.
   - **Proxy Fail-Closed Compression Handling & Runtime Hot-Reload** (`abe470bcf`, `f06c06bdb`, `02454d543`, `3cf15a387`): Rejected compressed `Content-Encoding` responses (`502 Bad Gateway`, pre-lowercase secret scrubbing) fail-closed on secret-bound HTTP / Mode 1 TLS / Mode 2 MITM requests; added additive `UpdateSandboxNetwork` and `ReloadSecrets` RPCs across `proto/pumice/v1/sandbox.proto`, `pumice-daemon`, and `pumice-py` with per-sandbox serialization and MITM CA failure rollback.
   - **Concurrent Soak Bench & Read-Only Prometheus Metrics** (`9947f87a0`, `51decf8e5`, `c2357d559`): Added `--soak` stress mode to `tools/pumice-bench` (`fork -> exec -> rollback -> PTY attach/detach -> workspace sync -> destroy` loop checking FD deltas, child processes, zombies, RSS/PSS drift, and P50/P95/P99 latency) and opt-in loopback `--metrics-addr` `/metrics` & `/healthz` HTTP exposition (`src/pumice-daemon/src/metrics.rs`) wired to spare-pool, fork/rollback, proxy, and disk lease metrics.
   - **Cgroup v2 Per-Sandbox Governance & Persistent Disk Hardening** (`411116a5f`, `bc09b9119`): Implemented per-sandbox `cpu.max` / `memory.max` / optional `io.max` governance in `src/pumice-daemon/src/cgroup.rs` with automatic daemon leaf self-migration and graceful degradation diagnostics in unprivileged LXC environments, plus live `/dev/kvm` `ENOSPC` quota exhaustion coverage and `Strict` vs `BestEffort` `CreateCheckpoint` persistent-disk unmount enforcement (`PUMICE_STRICT_DISK_CHECKPOINT` / `pumice.disk.checkpoint_mode`).
5. **v0.3 Release Readiness (Phase 2)**:
   - **CI & Automated Release Gate (`.github/workflows/pumice.yml`)**: Automated workspace build/test matrix, `cargo deny` hygiene, `pumice-py` unit tests/packaging, and release bundle verification.
   - **Daemon Service Lifecycle (`pumice daemon install|uninstall`)**: First-class `systemd --user` unit installation/removal matching the hardened template (`Delegate=yes` for cgroup v2 governance, `PUMICE_STRICT_DISK_CHECKPOINT=1`).
   - **CLI & MCP Hot-Reload Parity (`pumice sandbox update-network|reload-secrets`, `sandbox_update_network`, `sandbox_reload_secrets`)**: Live egress allowlist/TLS/MITM policy updates and host secret vault reloads across both CLI and stdio MCP tools without restarting running sandboxes.
   - **Reproducible Release Packaging & Zero-Root Installer (`tools/pumice-release/`)**: Added `package-release.sh` (building/packaging musl `firecracker` + `pumice-agent`, release `pumiced`/`pumice`/`pumice-bench`, `pumice-py` wheel/sdist, `systemd/pumiced.service.template`, optional `assets/`, `install.sh`, `LICENSE`, `PUMICE.md`, deterministic `SHA256SUMS`, and `--verify`), `install.sh` (checksum-verified user-local installer with `--prefix`, `--assets-dir`, `--install-systemd`, `--no-systemd`, `--dry-run`), and `tools/pumice-release/README.md`, synced into `PUMICE.md`.

---

## 5. v0.4 Wave 1 — HTTP/OpenAPI Gateway, TypeScript SDK, Live Hot-Reload E2E & Examples

1. **Opt-In Loopback HTTP/OpenAPI 3.1 Gateway (`pumiced`)**:
   - Added `--http-addr <LOOPBACK_ADDR>` and optional `--http-auth-token <TOKEN>` bearer auth on `pumiced` (disabled by default; strictly loopback-bound).
   - Serves `GET /openapi.json` (OpenAPI 3.1 specification), `GET /v1/healthz`, and `/v1/*` JSON REST routes covering capabilities, sandboxes, command execution, rollback, network/secret hot-reload, checkpoints/forking, CAS workspaces, and persistent disks.
2. **Zero-Runtime-Dependency TypeScript SDK (`sdk/typescript/`, `@pumice/sdk`) & CI Gate**:
   - Implemented `@pumice/sdk` (Node `>= 22.0.0`, ESM, zero runtime dependencies) exporting `PumiceClient`, `SandboxHandle`, `RolloutPool`, and `PumiceError` with `snake_case` REST payloads matching the OpenAPI 3.1 contract.
   - Wired TypeScript build/typecheck/lint/test CI gating into `.github/workflows/pumice.yml`.
3. **Live CLI/MCP Hot-Reload E2E Coverage & `output.rs` `Deny CONNECT` Parity**:
   - Added live `/dev/kvm` E2E test coverage verifying `pumice sandbox update-network` / `reload-secrets` and MCP `sandbox_update_network` / `sandbox_reload_secrets` hot-reload against running sandboxes.
   - Added `Deny CONNECT` human-readable output parity in `src/pumice-cli/src/output.rs` alongside JSON `deny_connect`.
4. **Realistic Agent Examples & v0.4 Docs (`examples/`, `PUMICE.md`)**:
   - Added `examples/README.md`, `examples/swe_bench_eval_loop.py` (parallel `RolloutPool` + CAS workspace branching/push/pull/diff + `<1 ms` rollback + optional `--metrics-addr` `/metrics` Prometheus delta), and `examples/http_gateway_agent.ts` (`@pumice/sdk` HTTP gateway lifecycle, hot-reload, rollback, and `RolloutPool`).
   - Updated `PUMICE.md` and this roadmap for v0.4 Wave 1.
5. **Upcoming Priorities**:
   - Native `aarch64` KVM CI validation and host Btrfs/XFS `FICLONE` verification.

---

## 6. v0.4 Wave 2 — HTTP Streaming, File Transfer, Systemd Gateway Hardening & Modularization

1. **HTTP Gateway Streaming & File Transfer (`POST /v1/sandboxes/{id}/run/stream`, `PUT/GET /v1/sandboxes/{id}/files`)**:
   - Added streaming command execution (`POST /v1/sandboxes/{id}/run/stream`) emitting incremental `stdout` / `stderr` / `exit` / `error` events over HTTP.
   - Added guest file transfer endpoints (`PUT /v1/sandboxes/{id}/files` and `GET /v1/sandboxes/{id}/files`) with matching OpenAPI 3.1 schemas.
2. **TypeScript SDK (`@pumice/sdk`) Wave 2 & Example Polish (`examples/http_gateway_agent.ts`)**:
   - Extended `PumiceClient` and `SandboxHandle` with `runStream`, `copyIn` / `copyInBytes`, and `copyOut` / `copyOutBytes`, and aligned `CapabilitiesResponse` / `HostDiagnostics` (`caps.host.host_arch`).
   - Updated `examples/http_gateway_agent.ts` to log `caps.host.host_arch` and demonstrate `copyInBytes` / `copyOutBytes` and `runStream` alongside live hot-reload, rollback, and `RolloutPool`.
3. **CLI `daemon` Modular Refactor & Systemd HTTP Gateway Flags (`src/pumice-cli/src/commands/daemon/`)**:
   - Split monolithic `src/pumice-cli/src/commands/daemon.rs` (1,396 LOC) into `src/pumice-cli/src/commands/daemon/{mod.rs,lifecycle.rs,systemd.rs,tests.rs}` (each `<= 500` LOC).
   - Added `--http-addr <ADDR>` (`IpAddr::is_loopback` validated, rendered in `ExecStart=`) and `--http-auth-token-file <PATH>` (control-char rejected, resolved, rendered as `EnvironmentFile=<escaped_path>` with zero plaintext token in `ExecStart=`, and non-`--dry-run` regular-file + Unix `mode & 0o077 == 0` enforcement) to `pumice daemon install`, verified with `systemd-analyze --user verify` and `src/pumice-cli/tests/daemon_systemd_integration.rs`.
4. **Documentation & Cross-Crate Modularization Sync**:
   - Synced `examples/README.md`, `PUMICE.md`, and this roadmap with v0.4 Wave 2 APIs, systemd HTTP gateway usage, and modular file layout.

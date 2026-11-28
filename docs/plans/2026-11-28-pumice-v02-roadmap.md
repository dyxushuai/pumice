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

## 2. v0.2 Wave 1 (Launching Immediately in Parallel)

1. **Track 1 — Zero-Root Guest→Host Proxy Tunnel (`VirtioConsole` Port 1 mux, ADR-0004)**:
   - Additive wire messages (`NetOpen`, `NetOpenAck`, `NetData`, `NetClose`) with `conn_id: u32`, bounded backpressure, and `epoch_id` isolation.
   - `pumice-agent`: configure `lo` (`127.0.0.1/8`), listen on `127.0.0.1:3128` inside its `epoll` loop, multiplex outbound proxy traffic over Port 1 with zero `tokio`.
   - `pumiced`: relay `NetOpen`/`NetData`/`NetClose` to the sandbox's registered `pumice-proxy` listener, fail closed when disabled/revoked, tear down all tunnels cleanly on rollback/remove/crash, and prove live on `/dev/kvm`.

2. **Track 2 — First-Class EROFS in `pumiced` & `pumice image import --fs erofs` + `pumiced` P-Core Affinity (ADR-0003)**:
   - Add `--rootfs-fs auto|ext4|erofs` to `pumiced` config/CLI, `doctor.rs` validation of `rootfs.erofs` alignment & DAX superblock (`CHUNKED_FILE` + uncompressed), and `baseline.rs`/`vmm_proc.rs` booting `rootfstype=erofs`.
   - Pin `pumiced` to the hybrid-CPU non-LP-E P-core mask (matching Firecracker children, no-op on homogeneous hosts) to eliminate `Fork-to-exec` / `grpc_rollback_us` scheduling jitter.
   - Add `--fs ext4|erofs` support to `pumice image import`.

3. **Track 3 — `pumice-py` Path B API, `pumice mcp` Workspace/Tree Tools & Developer Docs**:
   - Expose full `network`, `secret_placeholders`, and `workspace` (snapshot, branch, diff, push, pull, merge-back) APIs in `sdk/python/src/pumice/{client,aio,types}.py` + `pytest` coverage.
   - Expose workspace (`pumice_workspace_*`) and checkpoint-tree tools in `src/pumice-cli/src/mcp_tools.rs` + integration tests (strict zero-non-JSON stdout hygiene).
   - Author `PUMICE.md` and runnable examples under `examples/` (`rl_rollout_pool.py`, `coding_agent_workspace.py`).

---

## 3. v0.2 Wave 2 (Planned After Wave 1 Lands)

1. **HTTPS Upstream TLS / Opt-In MITM Secret Injection in `pumice-proxy`**: Support real `https://api.github.com` / `https://api.openai.com` secret brokering without exposing real keys to guest RAM/snapshots.
2. **Gate 2 / Gate 3 (`40 MiB`) Perf Recovery & Hardening**: Profile why `Fork-to-first-exec` (`5.54 ms`) and `40 MiB` rollback (`1035–1173 µs`) drifted above `5.0 ms` / `1000 µs` on idle host and restore comfortable `<5 ms` / `<1 ms` headroom across both `ext4` and `erofs`.
3. **Optional `virtio-blk` CoW Persistent Workspace Disk Tier**: Opt-in disk tier for multi-GB `target/` / `node_modules/` builds without degrading Path A's pure-RAM `<1 ms` rollback tier.
4. **Interactive PTY Streaming & Multi-Image CAS EROFS / ARM64 KVM**: `RunCommand` `tty: true` + resize, named persistent sessions, diff-only / deduplicated multi-image EROFS store, and `aarch64` KVM support.

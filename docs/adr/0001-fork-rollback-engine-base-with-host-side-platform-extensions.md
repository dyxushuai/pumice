---
status: accepted
date: 2026-11-27
---

# Fork/Rollback MicroVM Engine Base with Host-Side Platform Extensions

Pumice targets Linux/KVM hosts as an ultra-low-latency microVM fork and in-place rollback engine (Layer A: customized Firecracker, `MAP_PRIVATE` shared `C0` baselines, coalesced `MADV_DONTNEED` under default production seccomp, reconnect-free `VirtioConsole`, read-only DAX rootfs, and `tmpfs` writable overlay) and builds self-hosted coding-agent platform features (Layer B: default-deny egress proxy, host-side zero-trust secret injection, workspace/Git sync, and optional CoW persistent disks) strictly as host-side extensions outside the guest and `<1ms` rollback hot path. This architecture preserves our 2–3 orders of magnitude fork/rollback advantage for RL rollouts, evals, and tree-search while staying directly composable for enterprise self-hosted coding agents.

## Considered Options

- **Cross-platform local developer sandbox (macOS + Linux, ArcBox/Docker Desktop model)**: Rejected. Competes head-on in a crowded Apple Silicon/OCI market where KVM-specific in-place memory rollback provides no differentiation.
- **Guest-embedded credentials and stateful root disk coupled into the core runtime**: Rejected. Long-lived secrets inside guest RAM/snapshots break prompt-injection containment and cross-rollback safety; coupling large persistent disks into the base runtime destroys sub-millisecond in-place rollback.

## Consequences

- Linux `/dev/kvm` (bare metal, cloud metal, or Linux dev hosts) is the primary runtime target; macOS local desktop parity is explicitly out of scope for the core engine.
- Real credentials must never enter guest environment variables, guest RAM, or snapshot files—only opaque placeholders live inside the guest, substituted in-flight by a host-side proxy.
- `MADV_DONTNEED` in-place rollback reverts private dirty pages back to the shared read-only `C0` baseline file; `C0` baselines must contain no tenant secrets and must never be shared across untrusted security domains if customized with sensitive data.
- Large persistent coding workspaces (multi-GB `node_modules` / build caches) belong on an explicit Layer B CoW disk tier whose rollback uses block-level CoW snapshots rather than mutating Layer A's pure-RAM `<1ms` fast path.

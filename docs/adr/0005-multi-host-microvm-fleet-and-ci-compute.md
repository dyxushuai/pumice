---
status: accepted
date: 2026-12-02
---

# Multi-Host MicroVM Fleet Control Plane (`pumice-hub`) and Isolated AI CI / Review Compute

Pumice extends its Linux KVM microVM stack into a self-hosted, multi-host MicroVM fleet platform (`crates/pumice-hub`) delivering isolated, sub-millisecond-rollback compute for coding agents, untrusted GitHub CI steps, and execution-verified AI code review. Rather than wrapping disparate hypervisors behind a lowest-common-denominator API or replacing generic Docker-in-Docker CI runners, `pumice-hub` coordinates autonomous `pumiced` hosts via locality-first affinity scheduling (`WarmSpec` `C0` baselines and `FICLONE` `CacheKey` placement), GitHub OIDC zero-secret trust federation, and a hybrid control/data-plane topology.

## Locked Architectural Decisions

1. **Self-hosted BYO KVM fleet first**: Target teams and individuals running their own Linux `/dev/kvm` nodes (cloud bare-metal, Proxmox, or lab servers). Data models and APIs reserve `org_id` for future multi-tenancy without premature SaaS billing or multi-tenant quota machinery in MVP.
2. **Standalone `crates/pumice-hub` + SQLite WAL**: Build the fleet control plane as a dedicated crate and binary (`pumice-hub`) backed by embedded SQLite WAL (`FleetStore` trait), keeping zero external database dependencies for self-hosters while leaving a clean Postgres seam.
3. **Hybrid control & data plane**: Expose a single public HTTPS `pumice-hub` gateway that reverse-proxies GitHub Actions and non-direct clients (so `pumiced` hosts never need public IPs), while allowing CLI/MCP clients on Tailscale, WireGuard, or private networks to talk directly to the chosen `pumiced` host using a short-lived host-scoped lease token. In MVP, `pumice-hub` dials `pumiced` hosts outbound over private/VPN links; host-initiated NAT reverse tunnels are deferred to Phase 3.
4. **Zero-secret GitHub OIDC + static Org/API tokens**: Verify GitHub Actions OIDC JWTs against GitHub's JWKS and declaratively map `(repository, repository_owner, event_name, ref, job_workflow_ref)` to `(org_id, target_tier, egress_profile, cache_mode, resource_limits)`. External fork `pull_request` workflows authenticate with zero repository secrets, land strictly on `tier=untrusted-pr` hosts with read-only `CacheKey` mounts and zero operator privileges, and are guarded from day 1 by per-repo/per-PR concurrency caps, hard lease TTLs, and optional `author_association`/label gates. Non-GitHub CI, CLI, and MCP clients use static Org/API tokens.
5. **Host-local `C0` snapshots + lazy CPU-agnostic artifact hydration**: Keep Firecracker/`pumice-vmm` `C0` memory snapshots strictly local to each host (never migrated across heterogeneous CPUs/microarchitectures) and index them by a deterministic declarative `WarmSpec` hash (`oci_image_digest + setup_script_hash + arch + mem_mb + vcpu`). Cross-host hydration lazily pulls only CPU-agnostic artifacts (OCI images, content-addressed `pumice-cas` blobs, and `CacheKey` archives) from S3/R2 or peer `pumiced` nodes, then warms `C0` locally.
6. **Locality-first affinity scheduling**: Apply hard filters (`status == Ready`, matching `arch`, matching `tier`/labels, available RAM/PSS and sandbox headroom) followed by locality-first scoring (`warm C0 for WarmSpec` > `warm CacheKey` > `available RAM/PSS headroom`). Concurrent PR tests and AI review probes pack onto the same warm host to preserve `3.5 ms` forks and `0.22x` PSS sharing before spilling to a cold host.
7. **Explicit Host and Lease state machines**:
   - Host lifecycle: `Enrolling -> Ready -> Draining -> Offline` (heartbeat lease timeout promotes to `Offline`; `Draining` rejects new placements while letting in-flight CI/review jobs finish cleanly).
   - Lease lifecycle: `Pending -> Placed(host_id) -> Running -> Completed | Failed | Expired` (keyed by client idempotency tokens such as GitHub `run_id + job_id + attempt`; dual Hub + Host TTL enforcement prevents orphan sandboxes).
8. **GitHub CI & AI Review entrypoints**: Provide `pumice-sh/run-action` to offload untrusted build, test, or agent steps onto `pumice-hub`, alongside a reference `verified-ai-review.yml` workflow where an AI reviewer forks a PR sandbox in milliseconds, writes and runs a reproduction/PoC test, posts a review comment only when reproduced, and rolls back in `<1 ms` on false positives—while `pumice-cas` `merge_guard` gates any suggested patches.

## Daemon Prerequisite Seams

- Add `AuthPrincipal::Lease(LeaseTokenScope)` in `crates/pumice-daemon/src/http_gateway/auth.rs` confined to one `sandbox_id` and one `workspace_branch` across exec/rollback/CAS-sync/MCP (unlike existing `AuthPrincipal::Agent`, which is restricted exclusively to `POST /mcp`).
- Add `GET /v1/node/status` on `pumiced` reporting host `arch`, `labels`, physical/free memory and PSS headroom, running sandbox count, `SpareVmmPool` availability, and locally warm `WarmSpec` `C0` / `CacheKey` IDs.
- Standardize deterministic `WarmSpec` hashing and lazy CAS/`CacheKey` pull hooks on `pumiced`.

## Phased Rollout

- **Phase 1 — Minimal multi-host fleet**: `pumiced` node status + `AuthPrincipal::Lease`; `crates/pumice-hub` with SQLite WAL `FleetStore`, host state machine, locality affinity scheduler, static token + GitHub OIDC policy engine, and hybrid reverse proxy; `pumice fleet` CLI management.
- **Phase 2 — GitHub AI CI & verified AI Review**: `pumice-sh/run-action`, `verified-ai-review.yml` reference template, and `main`-branch push workflows to refresh `WarmSpec` and `CacheKey` baselines.
- **Phase 3 — Cold-node hydration & NAT traversal**: S3/R2-backed lazy `pumice-cas` / `CacheKey` synchronization and host-initiated bidirectional reverse tunnels into `pumice-hub`.

## Considered Options

- **Multi-hypervisor "SuperVMM" abstraction as the primary MVP thesis** (wrapping Firecracker, Cloud Hypervisor, QEMU, Apple Virtualization.framework, and libkrun): Rejected for MVP because lowest-common-denominator VM traits flatten away `<1 ms` dirty-page rollback and `0.22x` PSS sharing; capability-typed secondary backends can be layered later once real fleet workloads justify them.
- **Drop-in generic GitHub Actions runner replacement** (Docker-in-Docker, arbitrary TCP/UDP): Rejected because it conflicts with [ADR-0004](0004-virtio-console-proxy-tunnel-no-tap.md) (no TAP/`virtio-net`), competes in a crowded commodity market, and wastes Pumice's sub-millisecond rollback edge.
- **Kubernetes / Raft / shared distributed filesystem / live VM migration**: Rejected to keep self-hosted deployments a single binary with zero distributed-storage ops and full host autonomy.
- **Cross-host `C0` memory snapshot shipping**: Rejected due to CPUID/microarchitecture mismatch hazards on KVM restore and multi-hundred-MB network transfer latency.
- **Static-token-only GitHub authentication**: Rejected because GitHub withholds repository secrets on external fork `pull_request` workflows—blocking the core untrusted-PR execution use case.
- **Host-initiated NAT reverse tunnels in MVP**: Deferred to Phase 3 so Phase 1 stays focused on scheduler semantics, OIDC trust mapping, and hybrid routing over Tailscale/WireGuard/private HTTPS.

## Consequences

- Autonomous `pumiced` hosts survive a `pumice-hub` restart or outage without disrupting running microVMs, and remain directly reachable via `pumice remote` for operator debugging.
- External fork PRs run without guest secrets ([ADR-0004](0004-virtio-console-proxy-tunnel-no-tap.md)), without writable shared build caches (`FICLONE` `0o444` bases), and with `.git`/auto-exec surface protection (`merge_guard`).
- Each host builds each `WarmSpec` `C0` snapshot once locally after pulling CPU-agnostic artifacts; heterogeneous x86_64/arm64 hosts coexist safely in one fleet.
- Supporting keyless GitHub OIDC on public repositories requires strict per-repo/per-PR concurrency limits, short TTLs, and optional association/label policies enforced in `pumice-hub`.

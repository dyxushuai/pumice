---
status: accepted
date: 2026-11-27
---

# Kernel Read-Only CAS and Host-Side Workspace CAS, No FUSE in Guest Hot Path

Pumice will not mount FUSE-based branching filesystems (such as `LayerFS`) inside the microVM guest execution hot path. Instead, multi-image base deduplication will evolve via kernel-native read-only DAX filesystems (`ext4` -> `EROFS` with content-addressed block deduplication), while content-addressed workspace branching, persistence, diffing, and merging will live on the host control plane (Layer B).

## Considered Options

- **FUSE / `virtiofs` content-addressed branching filesystem mounted directly as the guest writable workspace**: Rejected. Crossing the guest/host FUSE boundary degrades heavy compile and metadata workloads (`cargo build`, `npm install`, large repo scans), introduces path-traversal attack surface, and only rewinds files rather than whole-machine state (RAM + running processes + open descriptors).
- **Per-image duplicated flat `ext4` files indefinitely**: Rejected beyond small image counts. Scaling to hundreds of SWE-bench or repository images requires block-level deduplication and shared host page cache.

## Consequences

- Layer A keeps native in-guest `tmpfs`/DAX I/O performance and whole-machine atomic `<1ms` rollback (files + memory + processes).
- Upgrading the read-only rootfs format from `ext4` to `EROFS` (still over `virtio-pmem` DAX) provides compact metadata, cross-VM host page-cache sharing, and content-addressed deduplication with zero FUSE overhead.
- Layer B can store checkpointed workspace deltas in a host-side CAS tree for fast multi-branch code review and safe merge-back into host Git repositories without slowing down in-VM execution.

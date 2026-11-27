---
status: accepted
date: 2026-11-27
---

# Offline OCI Image Import, No Runtime OCI Stack

Pumice will not implement an OCI runtime (`containerd`, `runc`, or multi-layer OverlayFS) inside the microVM execution path; instead, it will support the Docker/OCI ecosystem through an offline import step (`pumice image import`) that flattens OCI layers into a 2 MiB-aligned read-only image (`ext4`, later `EROFS`) with the static `pumice-agent` PID 1 and image metadata (`ENV`/`PATH`/`WORKDIR`) baked in. This unlocks existing SWE-bench and enterprise Dockerfiles without sacrificing `virtio-pmem` DAX or sub-millisecond rollback latency.

## Considered Options

- **Full OCI container runtime inside the microVM**: Rejected. Layer unpacking, overlay churn, and container-runtime semantics add startup jitter, storage overhead, and state complexity directly on the hot path.
- **Reject OCI completely and require custom `rootfs` build scripts**: Rejected. Most RL/eval environments (e.g., SWE-bench) and team repositories already distribute Dockerfiles/OCI images; forcing bespoke rootfs pipelines would block adoption.

## Consequences

- Runtime execution remains 100% flat read-only DAX + in-guest `tmpfs`, independent of whether an image originated from `tools/pumice-assets` or an imported OCI image.
- `pumice image import` becomes the first post-MVP-1 ecosystem adapter, optionally warming and saving a `C0` baseline snapshot immediately after import.
- Container-specific runtime features (e.g., arbitrary Docker `ENTRYPOINT` daemons or nested `systemd` units) are explicitly translated or out of scope for the minimal PID 1 `pumice-agent` boot path.

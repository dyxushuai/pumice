---
status: accepted
date: 2026-11-28
---

# Zero-Root Guest-to-Host Proxy Tunnel over VirtioConsole (No TAP / virtio-net)

Pumice will route guest outbound proxy traffic to the host-side `pumice-proxy` by multiplexing loopback TCP connections (`127.0.0.1:<proxy_port>` inside the guest) over the existing `VirtioConsole` Port 1 data channel (`NetOpen` / `NetOpenAck` / `NetData` / `NetClose` wire frames) rather than attaching `virtio-net` + host TAP devices. This delivers full zero-trust egress filtering and host-side secret placeholder injection for unprivileged users with zero `root`/`CAP_NET_ADMIN`, zero extra VirtIO devices or Firecracker seccomp changes, and zero impact on `<1 ms` in-place `PUT /vm/rollback`.

## Considered Options

- **`virtio-net` + TAP + host `nftables` DNAT**: Rejected as the default datapath. Requires `CAP_NET_ADMIN` / root setup on host, fails inside unprivileged containers/LXC, adds a stateful network device to `Vmm::rollback`, and widens the guest attack surface to raw L2/L3 packets.
- **`virtio-vsock` dedicated socket transport**: Rejected for MVP/v0.2. Adds a second VirtIO stream device that must be reset/reconnected on in-place rollback, whereas `VirtioConsole` already has reconnect-free `epoch_id` isolation and proven `<1 ms` rollback support.

## Consequences

- The guest has no external network interface (only `lo` `127.0.0.1`), making proxy bypass, raw packet spoofing, or direct LAN/IMDS access physically impossible at the VM boundary.
- On `PUT /vm/rollback`, guest loopback sockets vanish atomically with `MADV_DONTNEED`, and `epoch_id` increments drop any stale in-flight `NetData` frames automatically.
- Non-HTTP/TCP arbitrary protocols (raw UDP/ICMP) remain intentionally unsupported in the zero-root proxy mode; full `virtio-net` can remain an explicit future opt-in tier if ever needed.

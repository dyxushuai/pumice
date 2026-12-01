# Benchmarks

Measured with `crates/pumice-bench` against the static musl `pumice-vmm` release binary (default production seccomp, never `--no-seccomp`), `pumiced`, `pumice`, and verified offline Linux assets on `x86_64` (16 logical CPUs, Linux `7.0.14-30-pve`, `kvm.halt_poll_ns=200000`).

This container ran with competing external background load (`loadavg` `12.9` to `16.4`, flagged `CONTENDED` by `pumice-bench`). Acceptance thresholds were not relaxed.

## Six-gate acceptance suite (`--rootfs-fs both`, contended host)

| Gate | Target | `ext4` (70 MiB, `loadavg 14.8–16.4`) | `erofs` (28 MiB, `loadavg 13.4–14.8`) |
| --- | --- | --- | --- |
| 1a. Control ping RTT (`VMM <-> agent`) p50 | `< 50 us` | `45.6 us` (`p95 54.8`) **PASS** | `45.3 us` (`p95 55.9`) **PASS** |
| 1a (`--colocation`, single CPU pinned) p50 | `< 50 us` | `47.8 us` (`p95 55.6`) **PASS** | - |
| 1b. Minimal `/bin/echo` over UDS gRPC p50 | `< 2.0 ms` | `1.091 ms` **PASS** | `1.101 ms` **PASS** |
| 2. Warm fork-to-first-exec p50 | `< 5.0 ms` | `3.535 ms` (fork `1.050 ms`) **PASS** | `4.143 ms` (fork `1.022 ms`) **PASS** |
| 3 (1 MiB). In-place rollback p50 | `< 1000 us` | `656.0 us` (2608 pages) **PASS** | `1816.0 us` (2943 pages) **FAIL** |
| 3 (16 MiB). In-place rollback p50 | `< 1000 us` | `838.0 us` (6251 pages) **PASS** | `2080.0 us` (6575 pages) **FAIL** |
| 3 (40 MiB). In-place rollback p50 | `< 1000 us` | `1013.0 us` (12480 pages) **FAIL** | `2295.0 us` (12825 pages) **FAIL** |
| 4. Idle host CPU (5s window) | `< 0.10%` | `0.0185% vCPU` **PASS** | `0.0184% vCPU` **PASS** |
| 5. 16 concurrent siblings RSS / PSS | `PSS << RSS` | `46.1 / 10.0 MiB (0.22x)` **PASS** | `37.6 / 9.3 MiB (0.25x)` **PASS** |
| 6. `pumice mcp` stdio workflow | `0 non-JSON, 10 steps` | `13 lines / 0 / 10 steps` **PASS** | `13 lines / 0 / 10 steps` **PASS** |

On a contended host (`loadavg 13.4–16.4`), `ext4` clears 1 MiB and 16 MiB rollback under 1 ms and misses 40 MiB by 13 us (`985.0 us` at ~8.5 load). Read-only `erofs` cuts rootfs size by 42 MiB and drops 16-sibling mean RSS to 37.6 MiB, at higher rollback cost under heavy scheduling pressure.

## Concurrent lifecycle soak (`--soak`, `ext4`, 4 workers, `15.62s`)

Full lifecycle loop (`fork -> exec -> rollback -> PTY attach/detach -> workspace sync -> destroy`) at `loadavg 12.88 -> 14.24`:

- Throughput: `464` iterations in `15.62s` (`29.71 iter/s`); `fork p50 = 1.026 ms`, `full iteration p50 = 127.522 ms`.
- Leak checks (`PASSED`): `pumiced` open FDs `60 -> 60 (+0)`, `pumice-bench` open FDs `15 -> 15 (+0)`, zombie children `0 -> 0`, child processes `8 -> 8 (+0)`, leaked sandboxes `0`.

## Current limits

Local desktop VM parity on macOS is out of scope ([ADR-0001](adr/0001-fork-rollback-engine-base-with-host-side-platform-extensions.md)); microVMs require Linux `/dev/kvm`, and macOS clients connect remotely.

Pumice crates (including `pumice-vmm`) cross-check for `aarch64-unknown-linux-gnu` and static musl `pumice-agent` builds in CI (`tools/pumice-assets/kernel-aarch64.fragment`), while physical `aarch64 /dev/kvm` runtime validation has not yet run.

Gate 3 `<1 ms` p50 holds on quiet or moderately loaded hosts; heavy CPU contention can push 40 MiB `ext4` or `erofs` rollback tails past 1 ms.

## Reproduce locally

Build the static musl `pumice-vmm` and `pumice-agent` binaries, release host binaries (`pumiced`, `pumice`, `pumice-bench`), and offline assets first, then run `pumice-bench`:

```bash
# 1. Six-gate acceptance suite across both ext4 and erofs
./build/cargo_target/release/pumice-bench \
  --vmm-bin ./build/cargo_target/x86_64-unknown-linux-musl/release/pumice-vmm \
  --pumiced-bin ./build/cargo_target/release/pumiced \
  --pumice-bin ./build/cargo_target/release/pumice \
  --assets-dir ~/.local/share/pumice/assets/default \
  --rootfs-fs both

# 2. Single-CPU vCPU/VMM/client co-location RTT + JSON output
./build/cargo_target/release/pumice-bench \
  --vmm-bin ./build/cargo_target/x86_64-unknown-linux-musl/release/pumice-vmm \
  --pumiced-bin ./build/cargo_target/release/pumiced \
  --pumice-bin ./build/cargo_target/release/pumice \
  --rootfs-fs ext4 \
  --colocation \
  --json-out /tmp/pumice-bench.json

# 3. Concurrent lifecycle soak (4 workers)
./build/cargo_target/release/pumice-bench \
  --vmm-bin ./build/cargo_target/x86_64-unknown-linux-musl/release/pumice-vmm \
  --pumiced-bin ./build/cargo_target/release/pumiced \
  --pumice-bin ./build/cargo_target/release/pumice \
  --assets-dir ~/.local/share/pumice/assets/default \
  --rootfs-fs ext4 \
  --soak \
  --soak-concurrency 4
```

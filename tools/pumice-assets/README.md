# Pumice Offline Base Assets (`tools/pumice-assets`)

Reproducible build and verification pipeline for Pumice MVP 1 offline microVM assets (`x86_64`):

- **`vmlinux`**: Uncompressed `x86_64` Linux kernel built from Firecracker's CI microVM base config plus [`kernel.fragment`](./kernel.fragment). Every mandatory `CONFIG_*` symbol (`VIRTIO_PMEM`, `LIBNVDIMM`, `ND_BTT`, `DAX`, `FS_DAX`, `VIRTIO_CONSOLE`, `OVERLAY_FS`, `TMPFS`, `TMPFS_POSIX_ACL`, `TMPFS_XATTR`, `DEVTMPFS`, `HW_RANDOM_VIRTIO`, `ACPI`, `EXT4_FS`, etc.) is verified against `.config` before emitting `manifest.json`.
- **`rootfs.ext4`**: Minimal read-only Alpine `ext4` image (`busybox`, `coreutils`, `diffutils`, `patch`, `tar`, `gzip`, `git`, `ca-certificates`), formatted with `4096`-byte blocks (required by `ext4` `FS_DAX` on `x86_64`), journal disabled (`^has_journal`), and padded to an exact multiple of `2 MiB` (`Pmem::ALIGNMENT`).
- **`manifest.json`**: Asset metadata, canonical kernel cmdline (`console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet`), sizes, and SHA-256 digests.

## Default Asset Resolution Order

1. `$PUMICE_ASSETS_DIR`
2. `$XDG_DATA_HOME/pumice/assets/default`
3. `~/.local/share/pumice/assets/default`

## Usage

### Build kernel + RO rootfs (Unit 0 smoke-init default)

```bash
./tools/pumice-assets/build-assets.sh
```

### Embed `pumice-agent` PID 1 binary (reusing verified kernel)

```bash
./tools/pumice-assets/build-assets.sh \
  --skip-kernel \
  --agent-bin build/cargo_target/x86_64-unknown-linux-musl/release/pumice-agent
```

### Build rootfs without Docker

If Docker is unavailable, pass `--no-docker` (falls back to `alpine-minirootfs` + `fakeroot` + host `mkfs.ext4`):

```bash
./tools/pumice-assets/build-assets.sh --no-docker
```

### Verify with a real Firecracker `/dev/kvm` boot

```bash
./tools/pumice-assets/smoke-boot.sh \
  --assets-dir ~/.local/share/pumice/assets/default \
  --firecracker build/cargo_target/debug/firecracker
```

`smoke-boot.sh` verifies `manifest.json` SHA-256 digests, `2 MiB` alignment, every `CONFIG_*` entry in `kernel.fragment`, and boots a real microVM with `virtio-pmem` (`root_device: true`, `read_only: true`) and `rootflags=dax`, asserting that `/dev/pmem0` mounts `ro` + `dax`, the lower layer rejects writes, and the RAM-backed `tmpfs` + `overlayfs` upper layer is writable.

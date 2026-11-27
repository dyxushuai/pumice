# Pumice Offline Base Assets (`tools/pumice-assets`)

Reproducible build and verification pipeline for Pumice MVP 1 offline microVM assets (`x86_64`):

- **`vmlinux`**: Uncompressed `x86_64` Linux kernel built from Firecracker's CI microVM base config plus [`kernel.fragment`](./kernel.fragment). Every mandatory `CONFIG_*` symbol (`VIRTIO_PMEM`, `LIBNVDIMM`, `ND_BTT`, `DAX`, `FS_DAX`, `VIRTIO_CONSOLE`, `OVERLAY_FS`, `TMPFS`, `TMPFS_POSIX_ACL`, `TMPFS_XATTR`, `DEVTMPFS`, `HW_RANDOM_VIRTIO`, `ACPI`, `EXT4_FS`, `EROFS_FS`, etc.) is verified against `.config` before emitting `manifest.json`.
- **`rootfs.ext4`** (default) / **`rootfs.erofs`** (`--rootfs-fs erofs|both`): Minimal read-only Alpine rootfs (`busybox`, `coreutils`, `diffutils`, `patch`, `tar`, `gzip`, `git`, `ca-certificates`), formatted with `4096`-byte blocks (required by `FS_DAX` on `x86_64`) and aligned to an exact multiple of `2 MiB` (`Pmem::ALIGNMENT`). `ext4` disables journaling (`^has_journal`); `erofs` uses uncompressed `4096`-byte chunks with `-E noinline_data` so Linux enables `S_DAX` on regular files while deduplicating identical 4 KiB blocks.
- **`manifest.json`**: Asset metadata, canonical kernel cmdline (`console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet cryptomgr.notests=1`), sizes, and SHA-256 digests.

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

### Build kernel + RO EROFS DAX rootfs (or both ext4 + EROFS)

```bash
./tools/pumice-assets/build-assets.sh --rootfs-fs erofs --output-dir /tmp/pumice-erofs-assets
./tools/pumice-assets/build-assets.sh --rootfs-fs both --output-dir /tmp/pumice-both-assets
```

### Build rootfs without Docker

If Docker is unavailable, pass `--no-docker` (falls back to `alpine-minirootfs` + `fakeroot` + host `mkfs.ext4` / `mkfs.erofs`):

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

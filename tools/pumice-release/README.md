# Pumice Release Packaging & Zero-Root Installer (`tools/pumice-release`)

Reproducible release packaging, checksum verification, and zero-root user-local installation for Pumice.

## Bundle Layout

`package-release.sh` produces `<output-dir>/pumice-<version>-linux-<arch>.tar.gz` (plus `.tar.gz.sha256`) containing a top-level `pumice-<version>-linux-<arch>/` directory:

- `bin/`:
  - `pumice-vmm` (static musl release VMM with default production seccomp)
  - `pumiced` (release control-plane daemon)
  - `pumice` (release CLI and `pumice mcp` stdio server)
  - `pumice-hub` (multi-host microVM fleet control plane & OIDC gateway)
  - `pumice-bench` (release 6-gate KVM, `--soak`, and `--fleet-soak` benchmark suite)
  - `pumice-agent` (static musl PID 1 guest agent, verified free of `PT_INTERP`)
- `systemd/pumiced.service.template`: hardened `systemd --user` service template with `Delegate=yes` (for per-sandbox cgroup v2 governance) and `PUMICE_STRICT_DISK_CHECKPOINT=1`.
- `systemd/pumice-hub.service.template`: `systemd --user` control-plane service template (opt-in via `--install-hub-systemd`).
- `python/`: `pumice` Python SDK wheel (`.whl`) and source distribution (`.tar.gz`) built via `uv build` (unless `--skip-python`).
- `assets/` (optional, when `--assets-dir` is supplied): `vmlinux`, available `rootfs.ext4` / `rootfs.erofs`, `manifest.json`, and optional `vmlinux.config`.
- `install.sh`, `LICENSE`, `README.md`, and deterministic `SHA256SUMS`.

## Building & Verifying a Release Bundle

```bash
# Full build + packaging + end-to-end verification (with optional guest assets)
./tools/pumice-release/package-release.sh \
  --version 0.4.0 \
  --arch x86_64 \
  --assets-dir ~/.local/share/pumice/assets/default \
  --output-dir /tmp/pumice-release \
  --verify
```

Supported flags:

- `--version <ver>`: Release label for the tarball and folder (defaults to `[workspace.package].version` in root `Cargo.toml`).
- `--arch <arch>`: Target architecture (`x86_64` default, or `aarch64`).
- `--output-dir <dir>`: Destination directory (default: `build/release`).
- `--assets-dir <dir>`: Bundle verified offline assets (`vmlinux`, `manifest.json`, and `rootfs.ext4` / `rootfs.erofs`).
- `--skip-build`: Skip `cargo build` and package already-built release artifacts under `build/cargo_target` (or `CARGO_TARGET_DIR`).
- `--skip-python`: Skip `uv build` for `sdk/python`.
- `--verify`: Extract the tarball to a temporary directory, run `sha256sum -c SHA256SUMS`, smoke-test packaged binaries (`--help`/`--version` and static ELF check on `pumice-agent`), test `--dry-run`, and execute `install.sh --prefix <tmp> --no-systemd`.

## Installing from a Release Bundle (Zero-Root)

> **Two-stage installer design:** [`site/install.sh`](../../site/install.sh) (`https://pumice.sh/install.sh`) is the POSIX-`sh` remote bootstrapper that downloads and verifies release tarballs, then delegates Linux full-bundle installs to the packaged `install.sh` from this directory (while macOS CLI-only tarballs install `bin/pumice` directly).

```bash
tar -xzf pumice-0.3.0-linux-x86_64.tar.gz
cd pumice-0.3.0-linux-x86_64

# Preview actions after verifying SHA256SUMS
./install.sh --prefix ~/.local --dry-run

# Install binaries (0755), optional assets, Python distributions, and optional user systemd service
./install.sh --prefix ~/.local --install-systemd
```

Supported flags for `install.sh`:

- `--prefix <dir>`: User-local prefix (default: `~/.local`; installs binaries to `<prefix>/bin`).
- `--assets-dir <dir>`: Target directory for bundled assets (default: `<prefix>/share/pumice/assets/default`), or source directory of prebuilt assets when installing from a binary-only bundle.
- `--assets-src <dir>`: Explicit source directory of prebuilt offline assets to copy into `--assets-dir`.
- `--install-systemd`: Render `systemd/pumiced.service.template` to `~/.config/systemd/user/pumiced.service` and run `systemctl --user daemon-reload` + `systemctl --user enable --now pumiced.service`.
- `--install-hub-systemd`: Opt-in installation of `systemd/pumice-hub.service.template` to `~/.config/systemd/user/pumice-hub.service` for fleet control-plane nodes.
- `--no-systemd`: Skip systemd user unit setup (default).
- `--dry-run`: Verify `SHA256SUMS` and print planned commands without modifying the filesystem.

After installing with `--no-systemd`, you can verify your host and manage the user service directly with:

```bash
pumice doctor
pumice daemon install
```

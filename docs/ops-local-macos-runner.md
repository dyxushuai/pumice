# Self-hosted macOS CI runner (`dockur/macos` on Proxmox KVM)

Pumice CI's `macos-cli` job checks `pumice-cli` and `pumice-cas` across both `x86_64-apple-darwin` and `aarch64-apple-darwin`. By default it runs on GitHub-hosted `macos-latest`, and only for PRs touching CLI/CAS/Proto/Cargo files.

If you want PRs to use a fast self-hosted runner without waiting in GitHub's hosted macOS queue, you can set repository variable `USE_LOCAL_MACOS_RUNNER=true`.

## Host constraint on `dev-gtr7`

`dev-gtr7` is currently an unprivileged Proxmox LXC container (`CT 104`) running rootless Docker with **no `/dev/kvm`** exposed. Neither `dockur/macos` (needs `x86_64` `/dev/kvm`) nor `kido.sh` (needs `arm64` Linux `/dev/kvm` or Apple Silicon) can run inside `CT 104` directly.

To host `dockur/macos`, provision a **Proxmox KVM VM** (not an LXC container) on the PVE host with:

- **CPU type**: `host` (with nested KVM enabled on PVE if needed)
- **RAM**: `8 GiB+` (`RAM_SIZE: "6G"`)
- **Disk**: `80 GiB+` free (`DISK_SIZE: "64G"`)
- `/dev/kvm` and `/dev/net/tun` passed into Docker

> Note: Apple's macOS EULA restricts running macOS to Apple-branded hardware. Use `dockur/macos` only for personal/homelab PR testing, and keep official release builds (`.github/workflows/release.yml`) on GitHub-hosted `macos-latest`.

## 1. Boot `dockur/macos` inside the KVM VM

```yaml
# compose.yaml
services:
  macos:
    image: dockurr/macos
    container_name: pumice-macos-runner
    environment:
      VERSION: "15"
      RAM_SIZE: "6G"
      CPU_CORES: "4"
      DISK_SIZE: "64G"
    devices:
      - /dev/kvm
      - /dev/net/tun
    cap_add:
      - NET_ADMIN
    ports:
      - "127.0.0.1:8006:8006"
    volumes:
      - ./macos-storage:/storage
    restart: unless-stopped
```

Start with `docker compose up -d` and complete initial macOS setup via `http://127.0.0.1:8006` (via SSH port-forward).

## 2. Install Rust, `protoc`, and GitHub Actions runner (`osx-x64`)

Inside the macOS guest terminal:

```bash
xcode-select --install
brew install protobuf
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"
rustup target add aarch64-apple-darwin

# Download official GitHub Actions macOS x64 runner from Repo -> Settings -> Actions -> Runners
mkdir -p ~/actions-runner && cd ~/actions-runner
./config.sh \
  --url https://github.com/pumice-sh/pumice \
  --token "<REGISTRATION_TOKEN>" \
  --name "proxmox-macos-x64-1" \
  --labels "self-hosted,macOS,local"
./svc.sh install
./svc.sh start
```

## 3. Enable the opt-in repository variable

Once `proxmox-macos-x64-1` shows `Online` under GitHub Runners with labels `self-hosted`, `macOS`, `local`:

```bash
gh variable set USE_LOCAL_MACOS_RUNNER --repo pumice-sh/pumice --body "true"
```

When enabled, PRs opened by the repo owner will route `macos-cli` to `[self-hosted, macOS, local]` (running native `x86_64` tests + `aarch64-apple-darwin` cross-check), while external fork PRs and `release.yml` remain on GitHub-hosted `macos-latest`.

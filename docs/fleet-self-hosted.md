# Self-hosted multi-host fleet (`pumice-hub`)

`pumice-hub` coordinates multiple autonomous `pumiced` KVM hosts behind a single HTTPS control plane with locality-first scheduling, per-repo/PR concurrency caps, GitHub Actions OIDC trust mapping, and hybrid proxy/direct data-plane access.

## Topology

```text
GitHub Actions (OIDC JWT) ──HTTPS──▶ Reverse proxy (Caddy / nginx / Tailscale Serve)
                                            │
CLI / CI (`pm_hub_` token) ─────────────────┴──▶ pumice-hub (127.0.0.1:8444, SQLite WAL)
                                                       │
                                      Tailscale / WireGuard / private LAN
                                        ┌──────────────┴──────────────┐
                                        ▼                             ▼
                                  pumiced host A                pumiced host B
```

- `pumiced` nodes never need public IP addresses: `pumice-hub` polls `/v1/node/status` and places sandboxes over your private network (`Tailscale`, `WireGuard`, or LAN HTTPS).
- Untrusted GitHub workflows talk through `pumice-hub`'s lease proxy (`/v1/fleet/leases/{id}/proxy/*`); trusted clients on your private network can also receive direct host endpoints with short-lived host-scoped lease tokens (`--access-mode hybrid|direct`).

## 1. Prepare host `pumiced` nodes

On each Linux `/dev/kvm` host, verify `pumice doctor` and run `pumiced` bound to its private/VPN IP (or behind a local TLS reverse proxy) with a 32+ character `PUMICE_HTTP_AUTH_TOKEN` and optional scheduling labels (for example `--label tier=untrusted-pr`). See [quickstart-remote-macos.md](quickstart-remote-macos.md) for `pumiced` gateway setup options.

## 2. Run `pumice-hub` under `systemd --user`

1. Create `~/.config/pumice/pumice-hub.env` with `0600` permissions:

   ```bash
   install -d -m 0700 ~/.config/pumice ~/.local/share/pumice
   cat > ~/.config/pumice/pumice-hub.env <<EOF
   PUMICE_HUB_ADMIN_TOKEN=$(openssl rand -hex 24)
   PUMICE_HOST_KVM1_TOKEN=<pumiced-host-1-operator-token>
   PUMICE_HOST_KVM2_TOKEN=<pumiced-host-2-operator-token>
   EOF
   chmod 0600 ~/.config/pumice/pumice-hub.env
   ```

   Keep `PUMICE_HUB_BIND=127.0.0.1:8444` behind Caddy/nginx/Tailscale Serve TLS termination. If binding directly to a private non-loopback IP, set `PUMICE_HUB_ALLOW_REMOTE=true` (requires `PUMICE_HUB_ADMIN_TOKEN` >= 32 characters).

2. Install the unit from [pumice-hub.service.template](../tools/pumice-release/systemd/pumice-hub.service.template), substituting `__BIN_DIR__`, then start it:

   ```bash
   sed "s|__BIN_DIR__|$HOME/.local/bin|g" \
     tools/pumice-release/systemd/pumice-hub.service.template \
     > ~/.config/systemd/user/pumice-hub.service
   systemctl --user daemon-reload
   systemctl --user enable --now pumice-hub
   ```

## 3. Configure `pumice fleet` profiles

Store named hub profiles alongside your `pumice remote` profiles in `~/.config/pumice/config.json` (`0600`):

```bash
pumice fleet profile add prod \
  --url https://hub.example.internal \
  --token "$PUMICE_HUB_ADMIN_TOKEN" \
  --use

pumice fleet profile ls
```

`pumice fleet` resolves `--hub`, `--token`, `--ca-cert`, and `--hub-profile` (or `PUMICE_HUB_URL`, `PUMICE_HUB_TOKEN`, `PUMICE_HUB_CA_CERT`, `PUMICE_HUB_PROFILE`) before falling back to the active hub profile.

## 4. Enroll hosts, policies, and leases

Enroll hosts referencing environment variables from `pumice-hub.env` (`env:VAR`) or `file:/path` so host secrets are stored as references rather than raw tokens in SQLite:

```bash
pumice fleet host add kvm-eu-1 \
  --endpoint http://100.64.0.11:8080 \
  --auth-token-ref env:PUMICE_HOST_KVM1_TOKEN \
  --arch x86_64 \
  --label tier=untrusted-pr \
  --max-sandboxes 64 \
  --mem-reserve-mib 2048

pumice fleet host ls
pumice fleet status
```

Configure GitHub Actions OIDC trust policies and static `pm_hub_` CI tokens:

```bash
pumice fleet oidc add github-pr-ro \
  --repo-pattern "pumice-sh/*" \
  --target-tier untrusted-pr \
  --event pull_request \
  --cache-mode ro \
  --max-concurrent-per-repo 8 \
  --max-concurrent-per-pr 2 \
  --max-lease-ttl 30m

pumice fleet token mint local-ci \
  --role ci-runner \
  --allowed-tier untrusted-pr \
  --ttl 24h
```

Allocate, inspect, and release leases manually for verification or debugging:

```bash
pumice fleet lease create \
  --repo pumice-sh/pumice \
  --pr 42 \
  --branch pr/42 \
  --label tier=untrusted-pr \
  --ttl 15m \
  --access-mode hybrid

pumice fleet lease ls
pumice fleet lease release <lease-id>
```

## 5. Declarative `WarmSpec` prewarming & `main`-branch cache refresh

Declare your repository baseline in `pumice.toml` under `[warm]`:

```toml
version = 1

[warm]
oci_image_digest = "sha256:..."
setup_script_file = "./scripts/warm-setup.sh"
arch = "x86_64"
vcpus = 2
mem_mib = 1024
labels = { tier = "untrusted-pr" }
cache_key = "cargo-main"
cache_mount_path = "/cache"
cache_size_mib = 4096
cache_refresh_script = "cargo fetch --locked"
```

Prewarm matching `Ready` hosts across the fleet:

```bash
pumice fleet warm --from-config --dry-run
pumice fleet warm --from-config
pumice fleet warm --from-config --force-refresh-cache
```

For automated refreshes on `main` pushes with a `RW` OIDC policy (so PR jobs remain `RO` only), see [docs/examples/fleet-warm-main.yml](examples/fleet-warm-main.yml).

For keyless CI offloading and execution-verified AI PR review, see:
- [actions/pumice-run/README.md](../actions/pumice-run/README.md) — GitHub Action (`id-token: write`, CAS/tar sync, read-only `CacheKey`, rollback retries)
- [examples/verified_pr_reviewer/README.md](../examples/verified_pr_reviewer/README.md) and [docs/examples/verified-ai-review.yml](examples/verified-ai-review.yml) — PoC-verified PR reviewer that rolls back and suppresses unreproduced guesses

## 6. Host maintenance (`drain` / `undrain`)

Before upgrading `pumiced` or rebooting a KVM node:

```bash
pumice fleet host drain kvm-eu-1   # Stops new placements while active leases finish
pumice fleet host undrain kvm-eu-1 # Returns host to READY/OFFLINE scheduling
```

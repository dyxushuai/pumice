# `pumice-run` Action

Run untrusted pull-request builds, tests, or coding agents inside isolated KVM microVMs scheduled by `pumice-hub` using **keyless GitHub Actions OIDC** (`permissions: id-token: write`).

## Example (External Fork PR, Zero Secrets)

```yaml
name: Isolated PR Check

on:
  pull_request:

permissions:
  id-token: write
  contents: read

jobs:
  sandbox-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: ./actions/pumice-run
        with:
          hub-url: https://hub.example.internal
          tier: untrusted-pr
          oci-image-digest: sha256:your-image-digest
          cache-key: cargo-main
          max-retries: "1"
          command: |
            cargo test --locked
```

## Security Properties

- **Zero repository secrets on fork PRs**: authenticates directly with GitHub's signed OIDC JWT mapped on `pumice-hub` (`pumice fleet oidc add ...`).
- **Reverse-proxy isolation**: requests stay scoped to the lease's single `sandbox_id` through `/v1/fleet/leases/{id}/proxy/*`; the hub swaps in the short-lived host lease token server-side.
- **Immutable `0o444` cache bases**: PR policies default to `CacheMode::Ro`, mounting `FICLONE` bases read-only so untrusted code cannot poison shared dependency caches.
- **`merge_guard` patch validation**: when `export-patch: true`, patches touching `.git/`, `.github/workflows/`, `.env*`, `.cargo/config*`, or shell rc files are blocked unless `allow-high-risk-patch: true` is explicitly set.

## Key Inputs

| Input | Default | Description |
|---|---|---|
| `hub-url` | required | Control-plane HTTPS URL of `pumice-hub`. |
| `command` | required | Shell script executed inside `/bin/sh -euc`. |
| `hub-token` | `""` | Optional static `pm_hub_` token (omit to use GitHub OIDC). |
| `tier` | `untrusted-pr` | Host scheduling label (`labels.tier`). |
| `warm-spec-hash` / `oci-image-digest` | `""` | Warm `C0` checkpoint affinity hint. |
| `cache-key` | `""` | Shared `FICLONE` `CacheKey` mounted at `cache-mount-path` (`/cache`). |
| `sync-mode` | `auto` | `auto` (uses `pumice` CAS delta if installed, else `tar`), `cas`, `tar`, or `none`. |
| `max-retries` | `"0"` | Number of `<1 ms` dirty-page rollback retries on failure. |
| `export-patch` | `"false"` | Export a `merge_guard`-checked diff to `patch-file`. |

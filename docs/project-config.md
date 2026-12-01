# Project configuration (`pumice.toml`)

`pumice.toml` defines repeatable per-repository defaults for `pumice sandbox create`, `pumice sandbox fork`, and `pumice mcp` without repeating long CLI flags or committing secrets.

## Initialize a starter file

```bash
# Auto-detect Rust (`Cargo.toml`), Python (`pyproject.toml` / `requirements.txt`),
# Node (`package.json`), or fall back to minimal
pumice init

# Pick an explicit template
pumice init --template rust
pumice init --template python --output ./subproject/pumice.toml --force
```

Inspect or validate an existing file:

```bash
pumice config show
pumice config validate
```

## Discovery and precedence

When running `pumice sandbox create` or `pumice sandbox fork`, `pumice` walks upward from the current working directory until it finds `pumice.toml`.

Precedence order (highest wins):

```text
CLI flags  >  environment variables (`PUMICE_*`)  >  pumice.toml  >  pumiced defaults
```

Override or disable automatic discovery explicitly:

- `--config <PATH>` (or `PUMICE_PROJECT_CONFIG=<PATH>`): load a specific file instead of searching upward.
- `--no-project-config`: ignore any `pumice.toml` in the working directory tree.

Merge behavior:

- Scalar fields (`--vcpus`, `--mem-mib`, `--boot-timeout-ms`, `--image`, `<CHECKPOINT_ID>`, `--disk` / `--cache`, workspace source) fall back to `pumice.toml` only when omitted on the CLI.
- `env`, `labels`, `allow_hosts`, `upstream_tls_hosts`, `mitm_hosts`, and `secrets` combine project defaults with CLI overrides, with CLI values winning on conflicting keys or secret names.
- Relative `[workspace].dir` and `[[secrets]].host_file` paths resolve relative to the directory containing `pumice.toml`.
- `pumice mcp` and `pumice mcp config` use `[remote].profile` when neither `--remote-url` nor `--remote-profile` (`PUMICE_REMOTE_URL` / `PUMICE_PROFILE`) is passed.

## Schema reference (`version = 1`)

```toml
version = 1

[runtime]
image = "default"
checkpoint = "cp-warm"
vcpus = 4
mem_mib = 4096
boot_timeout_ms = 20000
env = { RUST_BACKTRACE = "1" }
labels = { team = "infra" }

[remote]
profile = "kvm-host"

[workspace]
dir = "."
mount_path = "/workspace"
git = true
# Or attach an existing CAS branch instead of `dir`:
# branch = "feature-x"

[disk]
id = "workspace-data"
mount_path = "/data"
read_only = false
# Or attach an ephemeral CoW clone from an immutable 0o444 cache base (`pumice cache promote`):
# [cache]
# key = "cargo-cache"
# mount_path = "/cargo-cache"
# read_only = true

[network]
enabled = true
allow_hosts = ["crates.io:443", "api.openai.com:443"]
deny_connect = true
upstream_tls_mode = "matched"
upstream_tls_hosts = ["api.openai.com"]
enable_mitm = false
# mitm_hosts = ["api.openai.com:443"]
# mitm_ca_guest_path = "/etc/ssl/pumice-mitm.crt"

[[secrets]]
name = "OPENAI_API_KEY"
host_env_var = "HOST_OPENAI_KEY"
# Or load from a host file:
# host_file = "./secrets/openai.key"
allowed_hosts = ["api.openai.com"]
placeholder = "pumice_secret_openai"
inject_query = false
inject_body = true
```

## Security invariants

- Unknown TOML keys are rejected (`deny_unknown_fields`).
- Inline secret literals are never accepted: `[[secrets]]` requires either `host_env_var` (an env var name without `=` or whitespace) or `host_file`, and conflicts with reserved proxy env vars (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) are rejected.
- Guest paths (`[workspace].mount_path`, `[disk].mount_path`, `[cache].mount_path`) must be absolute `/` paths without `..` or NUL bytes.
- `[disk]` and `[cache]` are mutually exclusive in `pumice.toml` (and `--disk` / `--cache` on the CLI).

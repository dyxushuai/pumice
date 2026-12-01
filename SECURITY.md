# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `< 0.5` | No (upgrade to `0.5.x`) |

## Reporting a Vulnerability

Do **not** open public GitHub issues, pull requests, or discussions for undisclosed security vulnerabilities.

Please report suspected vulnerabilities privately using GitHub Private Vulnerability Reporting:

- [Report a vulnerability](https://github.com/pumice-sh/pumice/security/advisories/new)

Include as much detail as possible to reproduce the issue (affected crate/component, steps or proof of concept, host kernel/distro if KVM-related, and potential impact). We will acknowledge receipt, investigate, and coordinate disclosure and a patched release before publishing details.

## Scope

Security-sensitive areas in Pumice include (see [docs/security-model.md](docs/security-model.md)):

- **Guest-to-host isolation (`pumice-vmm`, `pumice-agent`)**: KVM boundary, seccomp filters, cgroup v2 enforcement, and `VirtioConsole` framing.
- **Host filesystem & CAS safety (`pumice-cas`, `pumice-disk`)**: path traversal / symlink escapes (`openat2` / `RESOLVE_BENEATH`), `.git` and host-RCE merge-back guards, and anti-poisoning CoW cache isolation.
- **Zero-trust egress proxy (`pumice-proxy`)**: SSRF / private-IP blocking, L7 HTTP capability rules, `SecretVault` placeholder swapping, and response secret scrubbing.
- **Daemon & remote MCP access control (`pumice-daemon`, `pumice-cli`)**: operator vs. scoped agent bearer tokens, `/mcp` scope enforcement, and TLS certificate validation.

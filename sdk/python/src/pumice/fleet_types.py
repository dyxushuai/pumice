"""Typed dataclasses for the `pumice-hub` multi-host fleet control plane."""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) else None


def _opt_int(val: Any) -> int | None:
    return val if isinstance(val, int) and not isinstance(val, bool) else None


def _str_list(val: Any) -> tuple[str, ...]:
    if not isinstance(val, list):
        return ()
    return tuple(str(item) for item in val)


def _str_map(val: Any) -> dict[str, str]:
    if not isinstance(val, Mapping):
        return {}
    return {str(k): str(v) for k, v in val.items()}


@dataclass(frozen=True)
class HubHealthz:
    """Response from `GET /v1/healthz` on `pumice-hub`."""

    status: str
    service: str
    version: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HubHealthz:
        return cls(
            status=str(data.get("status", "")),
            service=str(data.get("service", "")),
            version=str(data.get("version", "")),
        )


@dataclass(frozen=True)
class FleetStatus:
    """Organization fleet capacity summary from `GET /v1/fleet/status`."""

    org_id: str
    total_hosts: int
    ready_hosts: int
    mem_total_mib: int
    mem_available_mib: int
    active_sandboxes: int
    active_leases: int
    warm_c0_count: int
    cache_key_count: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FleetStatus:
        return cls(
            org_id=str(data.get("org_id", "")),
            total_hosts=int(data.get("total_hosts", 0)),
            ready_hosts=int(data.get("ready_hosts", 0)),
            mem_total_mib=int(data.get("mem_total_mib", 0)),
            mem_available_mib=int(data.get("mem_available_mib", 0)),
            active_sandboxes=int(data.get("active_sandboxes", 0)),
            active_leases=int(data.get("active_leases", 0)),
            warm_c0_count=int(data.get("warm_c0_count", 0)),
            cache_key_count=int(data.get("cache_key_count", 0)),
        )


@dataclass(frozen=True)
class WarmSpec:
    """Declarative baseline specification hashed into per-host `C0` snapshots."""

    oci_image_digest: str
    arch: str = "x86_64"
    mem_mib: int = 512
    vcpu: int = 2
    setup_script: str | None = None
    setup_script_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "oci_image_digest": self.oci_image_digest,
            "arch": self.arch,
            "mem_mib": self.mem_mib,
            "vcpu": self.vcpu,
        }
        if self.setup_script is not None:
            payload["setup_script"] = self.setup_script
        if self.setup_script_hash is not None:
            payload["setup_script_hash"] = self.setup_script_hash
        return payload


@dataclass(frozen=True)
class WarmCacheSpec:
    """Declarative specification for refreshing a read-only `CacheKey` volume."""

    cache_key: str
    refresh_script: str
    mount_path: str = "/cache"
    size_mib: int = 4096
    timeout_secs: int = 600
    force_refresh: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "cache_key": self.cache_key,
            "refresh_script": self.refresh_script,
            "mount_path": self.mount_path,
            "size_mib": self.size_mib,
            "timeout_secs": self.timeout_secs,
            "force_refresh": self.force_refresh,
        }


@dataclass(frozen=True)
class WarmHostResult:
    """Per-host outcome within `POST /v1/fleet/warm`."""

    host_id: str
    c0_status: str
    checkpoint_id: str | None = None
    cache_status: str | None = None
    error: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmHostResult:
        return cls(
            host_id=str(data.get("host_id", "")),
            c0_status=str(data.get("c0_status", "")),
            checkpoint_id=_opt_str(data.get("checkpoint_id")),
            cache_status=_opt_str(data.get("cache_status")),
            error=_opt_str(data.get("error")),
        )


@dataclass(frozen=True)
class WarmFleetResult:
    """Aggregated fleet prewarm response from `POST /v1/fleet/warm`."""

    warm_spec_hash: str
    setup_script_sha256: str
    matched_hosts: int
    warmed_hosts: int
    skipped_hosts: int
    failed_hosts: int
    results: tuple[WarmHostResult, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmFleetResult:
        raw_results = data.get("results", [])
        parsed = (
            tuple(WarmHostResult.from_dict(r) for r in raw_results if isinstance(r, Mapping))
            if isinstance(raw_results, list)
            else ()
        )
        return cls(
            warm_spec_hash=str(data.get("warm_spec_hash", "")),
            setup_script_sha256=str(data.get("setup_script_sha256", "")),
            matched_hosts=int(data.get("matched_hosts", 0)),
            warmed_hosts=int(data.get("warmed_hosts", 0)),
            skipped_hosts=int(data.get("skipped_hosts", 0)),
            failed_hosts=int(data.get("failed_hosts", 0)),
            results=parsed,
        )


@dataclass(frozen=True)
class HostSummary:
    """Enrolled KVM host status and cached artifacts."""

    host_id: str
    org_id: str
    endpoint_url: str
    state: str
    arch: str
    labels: dict[str, str] = field(default_factory=dict)
    mem_total_mib: int = 0
    mem_available_mib: int = 0
    mem_reserve_mib: int = 0
    active_sandboxes: int = 0
    max_sandboxes: int = 0
    spare_pool_warm: int = 0
    ficlone_supported: bool = False
    last_heartbeat_ms: int | None = None
    created_at_ms: int = 0
    warm_c0_hashes: tuple[str, ...] = ()
    cache_keys: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HostSummary:
        return cls(
            host_id=str(data.get("host_id", "")),
            org_id=str(data.get("org_id", "")),
            endpoint_url=str(data.get("endpoint_url", "")),
            state=str(data.get("state", "")),
            arch=str(data.get("arch", "")),
            labels=_str_map(data.get("labels")),
            mem_total_mib=int(data.get("mem_total_mib", 0)),
            mem_available_mib=int(data.get("mem_available_mib", 0)),
            mem_reserve_mib=int(data.get("mem_reserve_mib", 0)),
            active_sandboxes=int(data.get("active_sandboxes", 0)),
            max_sandboxes=int(data.get("max_sandboxes", 0)),
            spare_pool_warm=int(data.get("spare_pool_warm", 0)),
            ficlone_supported=bool(data.get("ficlone_supported", False)),
            last_heartbeat_ms=_opt_int(data.get("last_heartbeat_ms")),
            created_at_ms=int(data.get("created_at_ms", 0)),
            warm_c0_hashes=_str_list(data.get("warm_c0_hashes")),
            cache_keys=_str_list(data.get("cache_keys")),
        )


@dataclass(frozen=True)
class DirectLeaseAccess:
    """Direct host data-plane endpoint and scoped lease token."""

    endpoint_url: str
    sandbox_id: str
    lease_token: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DirectLeaseAccess:
        return cls(
            endpoint_url=str(data.get("endpoint_url", "")),
            sandbox_id=str(data.get("sandbox_id", "")),
            lease_token=str(data.get("lease_token", "")),
        )


@dataclass(frozen=True)
class LeaseRecord:
    """Persisted fleet lease metadata."""

    lease_id: str
    org_id: str
    idempotency_key: str
    state: str
    principal_kind: str
    repo: str | None = None
    pr_number: int | None = None
    host_id: str | None = None
    sandbox_id: str | None = None
    workspace_branch: str | None = None
    access_mode: str = "HYBRID"
    cache_mode: str = "RO"
    mem_mib: int = 512
    vcpu: int = 2
    ttl_secs: int = 900
    expires_at_ms: int = 0
    created_at_ms: int = 0
    updated_at_ms: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LeaseRecord:
        return cls(
            lease_id=str(data.get("lease_id", "")),
            org_id=str(data.get("org_id", "")),
            idempotency_key=str(data.get("idempotency_key", "")),
            state=str(data.get("state", "")),
            principal_kind=str(data.get("principal_kind", "")),
            repo=_opt_str(data.get("repo")),
            pr_number=_opt_int(data.get("pr_number")),
            host_id=_opt_str(data.get("host_id")),
            sandbox_id=_opt_str(data.get("sandbox_id")),
            workspace_branch=_opt_str(data.get("workspace_branch")),
            access_mode=str(data.get("access_mode", "HYBRID")),
            cache_mode=str(data.get("cache_mode", "RO")),
            mem_mib=int(data.get("mem_mib", 512)),
            vcpu=int(data.get("vcpu", 2)),
            ttl_secs=int(data.get("ttl_secs", 900)),
            expires_at_ms=int(data.get("expires_at_ms", 0)),
            created_at_ms=int(data.get("created_at_ms", 0)),
            updated_at_ms=int(data.get("updated_at_ms", 0)),
        )


@dataclass(frozen=True)
class LeaseRunResult:
    """Command execution result returned over a fleet lease HTTP endpoint."""

    exit_code: int
    signal: int
    status: str
    stdout_bytes: bytes
    stderr_bytes: bytes
    timed_out: bool
    cancelled: bool
    error_message: str
    duration_ms: int

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.cancelled

    @property
    def stdout(self) -> str:
        return self.stdout_bytes.decode("utf-8", errors="replace")

    @property
    def stderr(self) -> str:
        return self.stderr_bytes.decode("utf-8", errors="replace")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LeaseRunResult:
        raw_stdout_b64 = data.get("stdout_b64")
        raw_stderr_b64 = data.get("stderr_b64")
        if isinstance(raw_stdout_b64, str) and raw_stdout_b64:
            stdout_bytes = base64.b64decode(raw_stdout_b64)
        else:
            stdout_bytes = str(data.get("stdout", "")).encode("utf-8")

        if isinstance(raw_stderr_b64, str) and raw_stderr_b64:
            stderr_bytes = base64.b64decode(raw_stderr_b64)
        else:
            stderr_bytes = str(data.get("stderr", "")).encode("utf-8")

        return cls(
            exit_code=int(data.get("exit_code", -1)),
            signal=int(data.get("signal", 0)),
            status=str(data.get("status", "")),
            stdout_bytes=stdout_bytes,
            stderr_bytes=stderr_bytes,
            timed_out=bool(data.get("timed_out", False)),
            cancelled=bool(data.get("cancelled", False)),
            error_message=str(data.get("error_message", "")),
            duration_ms=int(data.get("duration_ms", 0)),
        )


@dataclass(frozen=True)
class OidcPolicy:
    """GitHub Actions OIDC trust rule managed on `pumice-hub`."""

    policy_id: str
    org_id: str
    name: str
    issuer: str
    audience: str
    repo_pattern: str
    events: tuple[str, ...]
    ref_pattern: str | None
    workflow_ref_pattern: str | None
    target_tier: str
    egress_profile: str
    cache_mode: str
    max_concurrent_per_repo: int
    max_concurrent_per_pr: int
    max_lease_ttl_secs: int
    max_vcpu: int
    max_mem_mib: int
    enabled: bool
    created_at_ms: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OidcPolicy:
        return cls(
            policy_id=str(data.get("policy_id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            issuer=str(data.get("issuer", "")),
            audience=str(data.get("audience", "")),
            repo_pattern=str(data.get("repo_pattern", "")),
            events=_str_list(data.get("events")),
            ref_pattern=_opt_str(data.get("ref_pattern")),
            workflow_ref_pattern=_opt_str(data.get("workflow_ref_pattern")),
            target_tier=str(data.get("target_tier", "")),
            egress_profile=str(data.get("egress_profile", "")),
            cache_mode=str(data.get("cache_mode", "RO")),
            max_concurrent_per_repo=int(data.get("max_concurrent_per_repo", 0)),
            max_concurrent_per_pr=int(data.get("max_concurrent_per_pr", 0)),
            max_lease_ttl_secs=int(data.get("max_lease_ttl_secs", 0)),
            max_vcpu=int(data.get("max_vcpu", 0)),
            max_mem_mib=int(data.get("max_mem_mib", 0)),
            enabled=bool(data.get("enabled", True)),
            created_at_ms=int(data.get("created_at_ms", 0)),
        )


@dataclass(frozen=True)
class MintedHubApiToken:
    """Newly minted static hub API token (plaintext secret returned once)."""

    token_id: str
    token: str
    org_id: str
    name: str
    role: str
    allowed_tiers: tuple[str, ...]
    expires_at_ms: int | None
    created_at_ms: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MintedHubApiToken:
        return cls(
            token_id=str(data.get("token_id", "")),
            token=str(data.get("token", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            role=str(data.get("role", "")),
            allowed_tiers=_str_list(data.get("allowed_tiers")),
            expires_at_ms=_opt_int(data.get("expires_at_ms")),
            created_at_ms=int(data.get("created_at_ms", 0)),
        )


@dataclass(frozen=True)
class HubApiTokenSummary:
    """Metadata for an existing hub API token (redacted)."""

    token_id: str
    org_id: str
    name: str
    role: str
    allowed_tiers: tuple[str, ...]
    expires_at_ms: int | None
    revoked_at_ms: int | None
    created_at_ms: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HubApiTokenSummary:
        return cls(
            token_id=str(data.get("token_id", "")),
            org_id=str(data.get("org_id", "")),
            name=str(data.get("name", "")),
            role=str(data.get("role", "")),
            allowed_tiers=_str_list(data.get("allowed_tiers")),
            expires_at_ms=_opt_int(data.get("expires_at_ms")),
            revoked_at_ms=_opt_int(data.get("revoked_at_ms")),
            created_at_ms=int(data.get("created_at_ms", 0)),
        )

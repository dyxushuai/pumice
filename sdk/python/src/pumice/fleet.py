"""Synchronous HTTP/JSON fleet client targeting `pumice-hub`."""

from __future__ import annotations

import os
import ssl
import urllib.parse
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any

from pumice.errors import InvalidArgumentError, PreconditionError, PumiceError, SandboxNotFoundError
from pumice.fleet_http import (
    DEFAULT_HUB_TIMEOUT_SECS,
    DEFAULT_HUB_URL,
    JsonHttpTransport,
    require_non_empty,
    resolve_proxy_url,
)
from pumice.fleet_types import (
    DirectLeaseAccess,
    FleetStatus,
    HostSummary,
    HubApiTokenSummary,
    HubHealthz,
    LeaseRecord,
    LeaseRunResult,
    MintedHubApiToken,
    OidcPolicy,
    WarmCacheSpec,
    WarmFleetResult,
    WarmSpec,
)


class FleetLease:
    """Active leased sandbox handle supporting direct host or hub-proxied data paths."""

    def __init__(
        self,
        client: FleetClient,
        lease: LeaseRecord,
        *,
        proxy_url: str | None,
        direct: DirectLeaseAccess | None,
        prefer_direct: bool = True,
    ) -> None:
        self._client = client
        self.lease = lease
        self.proxy_url = proxy_url
        self.direct = direct
        self._released = False
        self._transport, self._is_direct = self._build_transport(prefer_direct=prefer_direct)

    def _build_transport(self, *, prefer_direct: bool) -> tuple[JsonHttpTransport, bool]:
        if prefer_direct and self.direct is not None:
            return (
                JsonHttpTransport(
                    self.direct.endpoint_url,
                    auth_token=self.direct.lease_token,
                    timeout=self._client.timeout,
                    ssl_context=self._client.ssl_context,
                ),
                True,
            )
        if self.proxy_url is not None:
            return (
                JsonHttpTransport(
                    self.proxy_url,
                    auth_token=self._client.auth_token,
                    timeout=self._client.timeout,
                    ssl_context=self._client.ssl_context,
                ),
                False,
            )
        if self.direct is not None:
            return (
                JsonHttpTransport(
                    self.direct.endpoint_url,
                    auth_token=self.direct.lease_token,
                    timeout=self._client.timeout,
                    ssl_context=self._client.ssl_context,
                ),
                True,
            )
        raise PreconditionError(
            f"Lease {self.lease.lease_id} does not expose a direct or proxy endpoint"
        )

    def use_mode(self, *, prefer_direct: bool = True) -> None:
        """Switch between direct host URL and hub reverse proxy for subsequent calls."""
        self._transport, self._is_direct = self._build_transport(prefer_direct=prefer_direct)

    @property
    def lease_id(self) -> str:
        return self.lease.lease_id

    @property
    def sandbox_id(self) -> str:
        if not self.lease.sandbox_id or not self.lease.sandbox_id.strip():
            raise PreconditionError(f"Lease {self.lease.lease_id} does not have a sandbox_id")
        return self.lease.sandbox_id

    @property
    def host_id(self) -> str | None:
        return self.lease.host_id

    @property
    def access_endpoint(self) -> str:
        return self._transport.base_url

    @property
    def is_direct(self) -> bool:
        return self._is_direct

    @property
    def released(self) -> bool:
        return self._released

    def __enter__(self) -> FleetLease:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._released:
            return
        try:
            self.release()
        except SandboxNotFoundError:
            self._released = True

    def get_sandbox(self) -> dict[str, Any]:
        sid = urllib.parse.quote(self.sandbox_id, safe="")
        resp = self._transport.request_json("GET", f"/v1/sandboxes/{sid}")
        sb = resp.get("sandbox")
        return dict(sb) if isinstance(sb, Mapping) else resp

    def run(
        self,
        command: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_ms: int | None = None,
    ) -> LeaseRunResult:
        argv = list(command)
        if not argv:
            raise InvalidArgumentError("command must not be empty")
        payload: dict[str, Any] = {"argv": argv}
        if cwd is not None:
            payload["cwd"] = cwd
        if env is not None:
            payload["env"] = dict(env)
        if timeout_ms is not None:
            if timeout_ms < 0:
                raise InvalidArgumentError(f"timeout_ms must be >= 0, got {timeout_ms}")
            payload["timeout_ms"] = timeout_ms

        req_timeout: float | None = None
        if timeout_ms is not None and timeout_ms > 0:
            req_timeout = max(self._transport.timeout, (timeout_ms / 1000.0) + 10.0)

        sid = urllib.parse.quote(self.sandbox_id, safe="")
        resp = self._transport.request_json(
            "POST", f"/v1/sandboxes/{sid}/run", json_body=payload, timeout=req_timeout
        )
        return LeaseRunResult.from_dict(resp)

    def rollback(self) -> dict[str, Any]:
        sid = urllib.parse.quote(self.sandbox_id, safe="")
        return self._transport.request_json("POST", f"/v1/sandboxes/{sid}/rollback")

    def upload_file(
        self, guest_path: str, data: bytes | str, *, mode: int | None = None
    ) -> dict[str, Any]:
        valid_path = require_non_empty(guest_path, "guest_path")
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        query: dict[str, str] = {"path": valid_path, "format": "single_file"}
        if mode is not None:
            query["mode"] = f"{mode:04o}"
        sid = urllib.parse.quote(self.sandbox_id, safe="")
        return self._transport.request_json(
            "PUT",
            f"/v1/sandboxes/{sid}/files",
            query=query,
            raw_body=raw,
            content_type="application/octet-stream",
        )

    def download_file(self, guest_path: str) -> bytes:
        valid_path = require_non_empty(guest_path, "guest_path")
        sid = urllib.parse.quote(self.sandbox_id, safe="")
        return self._transport.request_bytes(
            "GET",
            f"/v1/sandboxes/{sid}/files",
            query={"path": valid_path, "format": "single_file"},
            accept="application/octet-stream",
        )

    def release(self) -> bool:
        if self._released:
            return True
        released = self._client.release_lease(self.lease_id)
        self._released = released
        return released


class FleetClient:
    """Synchronous HTTP/JSON client for the `pumice-hub` multi-host fleet control plane."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        auth_token: str | None = None,
        timeout: float = DEFAULT_HUB_TIMEOUT_SECS,
        ca_cert: str | Path | None = None,
    ) -> None:
        resolved_url = base_url if base_url is not None else os.environ.get("PUMICE_HUB_URL")
        resolved_token = (
            auth_token if auth_token is not None else os.environ.get("PUMICE_HUB_TOKEN")
        )
        ssl_ctx = ssl.create_default_context(cafile=str(ca_cert)) if ca_cert is not None else None
        self._http = JsonHttpTransport(
            resolved_url or DEFAULT_HUB_URL,
            auth_token=resolved_token,
            timeout=timeout,
            ssl_context=ssl_ctx,
        )

    @property
    def base_url(self) -> str:
        return self._http.base_url

    @property
    def auth_token(self) -> str | None:
        return self._http.auth_token

    @property
    def timeout(self) -> float:
        return self._http.timeout

    @property
    def ssl_context(self) -> ssl.SSLContext | None:
        return self._http.ssl_context

    def close(self) -> None:
        return None

    def __enter__(self) -> FleetClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def healthz(self) -> HubHealthz:
        return HubHealthz.from_dict(self._http.request_json("GET", "/v1/healthz"))

    def status(self) -> FleetStatus:
        return FleetStatus.from_dict(self._http.request_json("GET", "/v1/fleet/status"))

    def list_hosts(self) -> list[HostSummary]:
        resp = self._http.request_json("GET", "/v1/fleet/hosts")
        raw = resp.get("hosts", [])
        if not isinstance(raw, list):
            return []
        return [HostSummary.from_dict(item) for item in raw if isinstance(item, Mapping)]

    def get_host(self, host_id: str) -> HostSummary:
        hid = urllib.parse.quote(require_non_empty(host_id, "host_id"), safe="")
        return HostSummary.from_dict(self._http.request_json("GET", f"/v1/fleet/hosts/{hid}"))

    def enroll_host(
        self,
        host_id: str,
        endpoint_url: str,
        auth_token_ref: str,
        *,
        ca_cert_pem: str | None = None,
        arch: str = "x86_64",
        labels: Mapping[str, str] | None = None,
        max_sandboxes: int = 64,
        mem_reserve_mib: int = 1024,
    ) -> HostSummary:
        payload: dict[str, Any] = {
            "host_id": require_non_empty(host_id, "host_id"),
            "endpoint_url": require_non_empty(endpoint_url, "endpoint_url"),
            "auth_token_ref": require_non_empty(auth_token_ref, "auth_token_ref"),
            "arch": arch,
            "max_sandboxes": max_sandboxes,
            "mem_reserve_mib": mem_reserve_mib,
        }
        if ca_cert_pem is not None:
            payload["ca_cert_pem"] = ca_cert_pem
        if labels is not None:
            payload["labels"] = dict(labels)
        resp = self._http.request_json("POST", "/v1/fleet/hosts", json_body=payload)
        return HostSummary.from_dict(resp)

    def drain_host(self, host_id: str) -> str:
        hid = urllib.parse.quote(require_non_empty(host_id, "host_id"), safe="")
        resp = self._http.request_json("POST", f"/v1/fleet/hosts/{hid}/drain")
        return str(resp.get("state", ""))

    def undrain_host(self, host_id: str) -> str:
        hid = urllib.parse.quote(require_non_empty(host_id, "host_id"), safe="")
        resp = self._http.request_json("POST", f"/v1/fleet/hosts/{hid}/undrain")
        return str(resp.get("state", ""))

    def delete_host(self, host_id: str) -> bool:
        hid = urllib.parse.quote(require_non_empty(host_id, "host_id"), safe="")
        resp = self._http.request_json("DELETE", f"/v1/fleet/hosts/{hid}")
        return bool(resp.get("deleted", False))

    def warm_fleet(
        self,
        spec: WarmSpec,
        *,
        labels: Mapping[str, str] | None = None,
        host_ids: Sequence[str] | None = None,
        checkpoint_name: str | None = None,
        setup_timeout_secs: int | None = None,
        force: bool = False,
        dry_run: bool = False,
        cache: WarmCacheSpec | None = None,
    ) -> WarmFleetResult:
        payload: dict[str, Any] = {
            "spec": spec.to_dict(),
            "force": force,
            "dry_run": dry_run,
        }
        if labels is not None:
            payload["labels"] = dict(labels)
        if host_ids is not None:
            payload["host_ids"] = list(host_ids)
        if checkpoint_name is not None:
            payload["checkpoint_name"] = checkpoint_name
        if setup_timeout_secs is not None:
            payload["setup_timeout_secs"] = setup_timeout_secs
        if cache is not None:
            payload["cache"] = cache.to_dict()
        return WarmFleetResult.from_dict(
            self._http.request_json("POST", "/v1/fleet/warm", json_body=payload)
        )

    def create_lease(
        self,
        *,
        idempotency_key: str | None = None,
        arch: str = "x86_64",
        labels: Mapping[str, str] | None = None,
        warm_spec_hash: str | None = None,
        warm_spec: WarmSpec | None = None,
        cache_key: str | None = None,
        cache_mount_path: str | None = None,
        repo: str | None = None,
        pr_number: int | None = None,
        workspace_branch: str | None = None,
        vcpu: int = 2,
        mem_mib: int = 512,
        ttl_secs: int = 900,
        access_mode: str = "HYBRID",
        cache_mode: str | None = None,
        allow_exec: bool = True,
        allow_rollback: bool = True,
        allow_cas_sync: bool = True,
        allow_mcp: bool = False,
        prefer_direct: bool = True,
    ) -> FleetLease:
        key = idempotency_key.strip() if isinstance(idempotency_key, str) else ""
        if not key:
            key = str(uuid.uuid4())
        payload: dict[str, Any] = {
            "idempotency_key": key,
            "arch": arch,
            "vcpu": vcpu,
            "mem_mib": mem_mib,
            "ttl_secs": ttl_secs,
            "access_mode": access_mode,
            "allow_exec": allow_exec,
            "allow_rollback": allow_rollback,
            "allow_cas_sync": allow_cas_sync,
            "allow_mcp": allow_mcp,
        }
        if labels is not None:
            payload["labels"] = dict(labels)
        if warm_spec_hash is not None:
            payload["warm_spec_hash"] = warm_spec_hash
        if warm_spec is not None:
            payload["warm_spec"] = warm_spec.to_dict()
        if cache_key is not None:
            payload["cache_key"] = cache_key
        if cache_mount_path is not None:
            payload["cache_mount_path"] = cache_mount_path
        if repo is not None:
            payload["repo"] = repo
        if pr_number is not None:
            payload["pr_number"] = pr_number
        if workspace_branch is not None:
            payload["workspace_branch"] = workspace_branch
        if cache_mode is not None:
            payload["cache_mode"] = cache_mode

        resp = self._http.request_json("POST", "/v1/fleet/leases", json_body=payload)
        raw_lease = resp.get("lease")
        if not isinstance(raw_lease, Mapping):
            raise PumiceError("Hub lease response missing `lease` object")
        raw_direct = resp.get("direct")
        direct = (
            DirectLeaseAccess.from_dict(raw_direct) if isinstance(raw_direct, Mapping) else None
        )
        proxy_url = resolve_proxy_url(self.base_url, resp.get("proxy_url"))
        return FleetLease(
            self,
            LeaseRecord.from_dict(raw_lease),
            proxy_url=proxy_url,
            direct=direct,
            prefer_direct=prefer_direct,
        )

    def list_leases(self) -> list[LeaseRecord]:
        resp = self._http.request_json("GET", "/v1/fleet/leases")
        raw = resp.get("leases", [])
        if not isinstance(raw, list):
            return []
        return [LeaseRecord.from_dict(item) for item in raw if isinstance(item, Mapping)]

    def get_lease(self, lease_id: str) -> LeaseRecord:
        lid = urllib.parse.quote(require_non_empty(lease_id, "lease_id"), safe="")
        return LeaseRecord.from_dict(self._http.request_json("GET", f"/v1/fleet/leases/{lid}"))

    def release_lease(self, lease_id: str) -> bool:
        lid = urllib.parse.quote(require_non_empty(lease_id, "lease_id"), safe="")
        resp = self._http.request_json("DELETE", f"/v1/fleet/leases/{lid}")
        return bool(resp.get("released", False))

    def create_oidc_policy(
        self,
        name: str,
        repo_pattern: str,
        target_tier: str,
        *,
        issuer: str | None = None,
        audience: str | None = None,
        events: Sequence[str] | None = None,
        ref_pattern: str | None = None,
        workflow_ref_pattern: str | None = None,
        egress_profile: str | None = None,
        cache_mode: str = "RO",
        max_concurrent_per_repo: int = 8,
        max_concurrent_per_pr: int = 2,
        max_lease_ttl_secs: int = 1800,
        max_vcpu: int = 4,
        max_mem_mib: int = 4096,
        enabled: bool = True,
    ) -> OidcPolicy:
        payload: dict[str, Any] = {
            "name": require_non_empty(name, "name"),
            "repo_pattern": require_non_empty(repo_pattern, "repo_pattern"),
            "target_tier": require_non_empty(target_tier, "target_tier"),
            "cache_mode": cache_mode,
            "max_concurrent_per_repo": max_concurrent_per_repo,
            "max_concurrent_per_pr": max_concurrent_per_pr,
            "max_lease_ttl_secs": max_lease_ttl_secs,
            "max_vcpu": max_vcpu,
            "max_mem_mib": max_mem_mib,
            "enabled": enabled,
        }
        if issuer is not None:
            payload["issuer"] = issuer
        if audience is not None:
            payload["audience"] = audience
        if events is not None:
            payload["events"] = list(events)
        if ref_pattern is not None:
            payload["ref_pattern"] = ref_pattern
        if workflow_ref_pattern is not None:
            payload["workflow_ref_pattern"] = workflow_ref_pattern
        if egress_profile is not None:
            payload["egress_profile"] = egress_profile
        return OidcPolicy.from_dict(
            self._http.request_json("POST", "/v1/fleet/oidc-policies", json_body=payload)
        )

    def list_oidc_policies(self) -> list[OidcPolicy]:
        resp = self._http.request_json("GET", "/v1/fleet/oidc-policies")
        raw = resp.get("policies", [])
        if not isinstance(raw, list):
            return []
        return [OidcPolicy.from_dict(item) for item in raw if isinstance(item, Mapping)]

    def delete_oidc_policy(self, policy_id: str) -> bool:
        pid = urllib.parse.quote(require_non_empty(policy_id, "policy_id"), safe="")
        resp = self._http.request_json("DELETE", f"/v1/fleet/oidc-policies/{pid}")
        return bool(resp.get("deleted", False))

    def mint_api_token(
        self,
        name: str,
        role: str,
        *,
        allowed_tiers: Sequence[str] | None = None,
        ttl_secs: int | None = None,
    ) -> MintedHubApiToken:
        payload: dict[str, Any] = {
            "name": require_non_empty(name, "name"),
            "role": require_non_empty(role, "role"),
        }
        if allowed_tiers is not None:
            payload["allowed_tiers"] = list(allowed_tiers)
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        return MintedHubApiToken.from_dict(
            self._http.request_json("POST", "/v1/fleet/api-tokens", json_body=payload)
        )

    def list_api_tokens(self) -> list[HubApiTokenSummary]:
        resp = self._http.request_json("GET", "/v1/fleet/api-tokens")
        raw = resp.get("tokens", [])
        if not isinstance(raw, list):
            return []
        return [HubApiTokenSummary.from_dict(item) for item in raw if isinstance(item, Mapping)]

    def revoke_api_token(self, token_id: str) -> bool:
        tid = urllib.parse.quote(require_non_empty(token_id, "token_id"), safe="")
        resp = self._http.request_json("DELETE", f"/v1/fleet/api-tokens/{tid}")
        return bool(resp.get("deleted", False))

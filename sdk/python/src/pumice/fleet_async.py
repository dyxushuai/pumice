"""Asynchronous wrappers around `FleetClient` and `FleetLease`."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any

from pumice.errors import SandboxNotFoundError
from pumice.fleet import FleetClient, FleetLease
from pumice.fleet_http import DEFAULT_HUB_TIMEOUT_SECS
from pumice.fleet_types import (
    FleetStatus,
    HostSummary,
    HubApiTokenSummary,
    HubHealthz,
    LeaseRecord,
    LeaseRunResult,
    MintedHubApiToken,
    OidcPolicy,
    WarmFleetResult,
    WarmSpec,
)


class AsyncFleetLease:
    """Async wrapper around [`FleetLease`] using `asyncio.to_thread`."""

    def __init__(self, inner: FleetLease) -> None:
        self._inner = inner

    @property
    def lease(self) -> LeaseRecord:
        return self._inner.lease

    @property
    def lease_id(self) -> str:
        return self._inner.lease_id

    @property
    def sandbox_id(self) -> str:
        return self._inner.sandbox_id

    @property
    def host_id(self) -> str | None:
        return self._inner.host_id

    @property
    def access_endpoint(self) -> str:
        return self._inner.access_endpoint

    @property
    def is_direct(self) -> bool:
        return self._inner.is_direct

    @property
    def released(self) -> bool:
        return self._inner.released

    def use_mode(self, *, prefer_direct: bool = True) -> None:
        self._inner.use_mode(prefer_direct=prefer_direct)

    async def __aenter__(self) -> AsyncFleetLease:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._inner.released:
            return
        try:
            await self.release()
        except SandboxNotFoundError:
            pass

    async def get_sandbox(self) -> dict[str, Any]:
        return await asyncio.to_thread(self._inner.get_sandbox)

    async def run(
        self,
        command: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_ms: int | None = None,
    ) -> LeaseRunResult:
        return await asyncio.to_thread(
            self._inner.run, command, cwd=cwd, env=env, timeout_ms=timeout_ms
        )

    async def rollback(self) -> dict[str, Any]:
        return await asyncio.to_thread(self._inner.rollback)

    async def upload_file(
        self, guest_path: str, data: bytes | str, *, mode: int | None = None
    ) -> dict[str, Any]:
        return await asyncio.to_thread(self._inner.upload_file, guest_path, data, mode=mode)

    async def download_file(self, guest_path: str) -> bytes:
        return await asyncio.to_thread(self._inner.download_file, guest_path)

    async def release(self) -> bool:
        return await asyncio.to_thread(self._inner.release)


class AsyncFleetClient:
    """Async wrapper around [`FleetClient`] using `asyncio.to_thread`."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        auth_token: str | None = None,
        timeout: float = DEFAULT_HUB_TIMEOUT_SECS,
        ca_cert: str | Path | None = None,
    ) -> None:
        self._inner = FleetClient(
            base_url, auth_token=auth_token, timeout=timeout, ca_cert=ca_cert
        )

    @property
    def base_url(self) -> str:
        return self._inner.base_url

    async def close(self) -> None:
        self._inner.close()

    async def __aenter__(self) -> AsyncFleetClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def healthz(self) -> HubHealthz:
        return await asyncio.to_thread(self._inner.healthz)

    async def status(self) -> FleetStatus:
        return await asyncio.to_thread(self._inner.status)

    async def list_hosts(self) -> list[HostSummary]:
        return await asyncio.to_thread(self._inner.list_hosts)

    async def get_host(self, host_id: str) -> HostSummary:
        return await asyncio.to_thread(self._inner.get_host, host_id)

    async def enroll_host(
        self,
        host_id: str,
        endpoint_url: str,
        auth_token_ref: str,
        **kwargs: Any,
    ) -> HostSummary:
        return await asyncio.to_thread(
            self._inner.enroll_host, host_id, endpoint_url, auth_token_ref, **kwargs
        )

    async def drain_host(self, host_id: str) -> str:
        return await asyncio.to_thread(self._inner.drain_host, host_id)

    async def undrain_host(self, host_id: str) -> str:
        return await asyncio.to_thread(self._inner.undrain_host, host_id)

    async def delete_host(self, host_id: str) -> bool:
        return await asyncio.to_thread(self._inner.delete_host, host_id)

    async def warm_fleet(self, spec: WarmSpec, **kwargs: Any) -> WarmFleetResult:
        return await asyncio.to_thread(self._inner.warm_fleet, spec, **kwargs)

    async def create_lease(self, **kwargs: Any) -> AsyncFleetLease:
        lease = await asyncio.to_thread(self._inner.create_lease, **kwargs)
        return AsyncFleetLease(lease)

    async def list_leases(self) -> list[LeaseRecord]:
        return await asyncio.to_thread(self._inner.list_leases)

    async def get_lease(self, lease_id: str) -> LeaseRecord:
        return await asyncio.to_thread(self._inner.get_lease, lease_id)

    async def release_lease(self, lease_id: str) -> bool:
        return await asyncio.to_thread(self._inner.release_lease, lease_id)

    async def create_oidc_policy(
        self, name: str, repo_pattern: str, target_tier: str, **kwargs: Any
    ) -> OidcPolicy:
        return await asyncio.to_thread(
            self._inner.create_oidc_policy, name, repo_pattern, target_tier, **kwargs
        )

    async def list_oidc_policies(self) -> list[OidcPolicy]:
        return await asyncio.to_thread(self._inner.list_oidc_policies)

    async def delete_oidc_policy(self, policy_id: str) -> bool:
        return await asyncio.to_thread(self._inner.delete_oidc_policy, policy_id)

    async def mint_api_token(self, name: str, role: str, **kwargs: Any) -> MintedHubApiToken:
        return await asyncio.to_thread(self._inner.mint_api_token, name, role, **kwargs)

    async def list_api_tokens(self) -> list[HubApiTokenSummary]:
        return await asyncio.to_thread(self._inner.list_api_tokens)

    async def revoke_api_token(self, token_id: str) -> bool:
        return await asyncio.to_thread(self._inner.revoke_api_token, token_id)

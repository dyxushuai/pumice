"""Asynchronous `grpc.aio` client, `AsyncSandbox` handle, and `AsyncRolloutPool` for Pumice."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import TypeVar, cast

import grpc
import grpc.aio

from pumice._proto.pumice.v1 import sandbox_pb2 as pb
from pumice._proto.pumice.v1 import sandbox_pb2_grpc as pb_grpc
from pumice.archive import (
    DEFAULT_MAX_COPY_BYTES,
    DEFAULT_MAX_COPY_FILES,
    iter_copy_to_requests,
    pack_local_path,
    write_downloaded_payload,
)
from pumice.errors import PumiceError, SandboxNotFoundError, raise_for_rpc_error
from pumice.paths import resolve_image_assets_dir, resolve_socket_path, socket_to_grpc_target
from pumice.types import (
    Capabilities,
    CheckpointInfo,
    CheckpointNode,
    CopyResult,
    RollbackResult,
    RunEvent,
    RunResult,
    SandboxInfo,
    SandboxState,
    build_checkpoint_tree,
)

T = TypeVar("T")
R = TypeVar("R")

_DEFAULT_CHANNEL_OPTIONS = [
    # Rust `tonic`/`hyper` enforces strict RFC 3986 HTTP/2 `:authority`; UDS targets otherwise
    # emit percent-encoded paths that trigger HTTP/2 PROTOCOL_ERROR (`RST_STREAM` code 1).
    ("grpc.default_authority", "localhost"),
    ("grpc.max_send_message_length", 64 * 1024 * 1024),
    ("grpc.max_receive_message_length", 64 * 1024 * 1024),
]


class AsyncSandbox:
    """Async handle to a live microVM sandbox managed by `pumiced`."""

    def __init__(
        self,
        client: AsyncPumiceClient,
        info: SandboxInfo,
        *,
        boot_us: int = 0,
        fork_us: int = 0,
    ) -> None:
        self._client = client
        self.info = info
        self.boot_us = boot_us
        self.fork_us = fork_us
        self._removed = False

    @property
    def id(self) -> str:
        return self.info.id

    async def refresh(self) -> SandboxInfo:
        self.info = await self._client.get(self.id)
        return self.info

    async def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> RunResult:
        return await self._client.run(self.id, argv, cwd=cwd, env=env, timeout_ms=timeout_ms)

    def run_stream(
        self,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> AsyncIterator[RunEvent]:
        return self._client.run_stream(self.id, argv, cwd=cwd, env=env, timeout_ms=timeout_ms)

    async def rollback(self) -> RollbackResult:
        res = await self._client.rollback(self.id)
        self.info = res.sandbox
        return res

    async def checkpoint(
        self,
        *,
        name: str = "",
        labels: Mapping[str, str] | None = None,
    ) -> CheckpointInfo:
        return await self._client.checkpoint(self.id, name=name, labels=labels)

    async def copy_in(self, local_path: str | os.PathLike[str], guest_path: str) -> CopyResult:
        return await self._client.copy_in(self.id, local_path, guest_path)

    async def copy_in_bytes(
        self,
        data: bytes,
        guest_path: str,
        *,
        mode: int = 0o644,
    ) -> CopyResult:
        return await self._client.copy_in_bytes(self.id, data, guest_path, mode=mode)

    async def copy_out(
        self,
        guest_path: str,
        local_path: str | os.PathLike[str],
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> CopyResult:
        return await self._client.copy_out(
            self.id,
            guest_path,
            local_path,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    async def copy_out_bytes(
        self,
        guest_path: str,
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> bytes:
        return await self._client.copy_out_bytes(
            self.id,
            guest_path,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    async def remove(self, *, force: bool = True) -> None:
        if self._removed:
            return
        try:
            await self._client.remove(self.id, force=force)
        except SandboxNotFoundError:
            self._removed = True
            return
        self._removed = True

    async def __aenter__(self) -> AsyncSandbox:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.remove(force=True)


class AsyncRolloutPool:
    """Async pool of sibling microVM sandboxes forked from a warm `C0` checkpoint.

    Ideal for high-throughput asyncio RL rollouts and SWE-bench eval loops: runs up to
    `size` concurrent tasks across forked siblings and rolls each sibling back in place
    between tasks.
    """

    def __init__(
        self,
        client: AsyncPumiceClient,
        checkpoint_id: str,
        *,
        size: int,
        name_prefix: str = "rollout",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
    ) -> None:
        if size <= 0:
            raise ValueError(f"AsyncRolloutPool size must be >= 1, got {size}")
        self._client = client
        self._checkpoint_id = checkpoint_id
        self._size = size
        self._name_prefix = name_prefix
        self._labels = dict(labels) if labels else None
        self._prewarm_hot_pages = prewarm_hot_pages
        self._sandboxes: list[AsyncSandbox] = []
        self._map_lock = asyncio.Lock()
        self._closed = False

    async def start(self) -> AsyncRolloutPool:
        if self._closed:
            raise RuntimeError("AsyncRolloutPool is closed")
        if self._sandboxes:
            return self
        self._sandboxes = await self._client.fork_batch(
            self._checkpoint_id,
            self._size,
            name_prefix=self._name_prefix,
            labels=self._labels,
            prewarm_hot_pages=self._prewarm_hot_pages,
        )
        return self

    @property
    def sandboxes(self) -> list[AsyncSandbox]:
        return list(self._sandboxes)

    async def map(
        self,
        fn: Callable[[AsyncSandbox, T], Awaitable[R]],
        items: Iterable[T],
        *,
        rollback_between: bool = True,
    ) -> list[R]:
        """Run `await fn(sandbox, item)` across pooled siblings, preserving input order."""
        if self._closed:
            raise RuntimeError("AsyncRolloutPool is closed")
        item_list = list(items)
        if not item_list:
            return []

        async with self._map_lock:
            if self._closed:
                raise RuntimeError("AsyncRolloutPool is closed")
            if not self._sandboxes:
                await self.start()

            worker_count = min(len(self._sandboxes), len(item_list))
            slots: list[AsyncSandbox | None] = list(self._sandboxes)
            results: list[R | None] = [None] * len(item_list)
            next_idx = 0
            stop = False
            first_error: BaseException | None = None

            def _record_error(err: BaseException) -> None:
                nonlocal first_error, stop
                if first_error is None:
                    first_error = err
                stop = True

            async def _worker(slot_idx: int) -> None:
                nonlocal next_idx
                sb = slots[slot_idx]
                assert sb is not None
                while not stop and not self._closed:
                    if next_idx >= len(item_list):
                        return
                    idx = next_idx
                    next_idx += 1
                    item = item_list[idx]
                    fn_failed = False
                    try:
                        results[idx] = await fn(sb, item)
                    except BaseException as err:
                        fn_failed = True
                        _record_error(err)

                    if rollback_between and not self._closed:
                        try:
                            await sb.rollback()
                        except BaseException as rb_err:
                            slots[slot_idx] = None
                            try:
                                await sb.remove(force=True)
                            except Exception:
                                pass
                            if not fn_failed:
                                _record_error(rb_err)
                            return
                    if fn_failed:
                        return

            workers = [asyncio.create_task(_worker(i)) for i in range(worker_count)]
            try:
                await asyncio.gather(*workers)
            except BaseException:
                for task in workers:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*workers, return_exceptions=True)
                raise
            finally:
                self._sandboxes = [sb for sb in slots if sb is not None]

            if first_error is not None:
                raise first_error
            return cast(list[R], results)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        results = await asyncio.gather(
            *(sb.remove(force=True) for sb in self._sandboxes),
            return_exceptions=True,
        )
        self._sandboxes.clear()
        for res in results:
            if isinstance(res, Exception):
                raise res

    async def __aenter__(self) -> AsyncRolloutPool:
        return await self.start()

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()


class AsyncPumiceClient:
    """Thin asynchronous `grpc.aio` client over `pumiced`'s local Unix domain socket."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str] | None = None,
        *,
        timeout: float | None = 60.0,
        channel: grpc.aio.Channel | None = None,
    ) -> None:
        self.socket_path: Path = resolve_socket_path(socket_path)
        self.timeout = timeout
        if channel is not None:
            self._channel = channel
            self._owns_channel = False
        else:
            self._channel = grpc.aio.insecure_channel(
                socket_to_grpc_target(self.socket_path),
                options=_DEFAULT_CHANNEL_OPTIONS,
            )
            self._owns_channel = True
        self._stub = pb_grpc.SandboxServiceStub(self._channel)

    async def close(self) -> None:
        if self._owns_channel:
            await self._channel.close()

    async def __aenter__(self) -> AsyncPumiceClient:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def capabilities(self) -> Capabilities:
        try:
            resp = await self._stub.GetCapabilities(
                pb.GetCapabilitiesRequest(), timeout=self.timeout
            )
            return Capabilities.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def create(
        self,
        *,
        name: str = "",
        vcpus: int = 0,
        mem_mib: int = 0,
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        assets_dir: str | os.PathLike[str] | None = None,
        image: str | None = None,
        images_dir: str | os.PathLike[str] | None = None,
        boot_timeout_ms: int = 0,
    ) -> AsyncSandbox:
        if image is not None and assets_dir is not None:
            raise ValueError("pass either `image` or `assets_dir`, not both")
        resolved_assets = ""
        if image is not None:
            resolved_assets = str(resolve_image_assets_dir(image, images_dir=images_dir))
        elif assets_dir is not None:
            resolved_assets = os.fspath(assets_dir)

        try:
            resp = await self._stub.CreateSandbox(
                pb.CreateSandboxRequest(
                    name=name,
                    vcpu_count=vcpus,
                    mem_size_mib=mem_mib,
                    env=dict(env) if env else {},
                    labels=dict(labels) if labels else {},
                    assets_dir=resolved_assets,
                    boot_timeout_ms=boot_timeout_ms,
                ),
                timeout=self.timeout,
            )
            return AsyncSandbox(
                self,
                SandboxInfo.from_proto(resp.sandbox),
                boot_us=resp.boot_us,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def get(self, sandbox_id: str) -> SandboxInfo:
        try:
            resp = await self._stub.GetSandbox(
                pb.GetSandboxRequest(sandbox_id=sandbox_id),
                timeout=self.timeout,
            )
            return SandboxInfo.from_proto(resp.sandbox)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def list(
        self,
        *,
        states: Sequence[SandboxState] | None = None,
        labels: Mapping[str, str] | None = None,
        parent_checkpoint_id: str = "",
    ) -> list[SandboxInfo]:
        try:
            resp = await self._stub.ListSandboxes(
                pb.ListSandboxesRequest(
                    states=[int(s) for s in states] if states else [],
                    label_selector=dict(labels) if labels else {},
                    parent_checkpoint_id=parent_checkpoint_id,
                ),
                timeout=self.timeout,
            )
            return [SandboxInfo.from_proto(sb) for sb in resp.sandboxes]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def remove(self, sandbox_id: str, *, force: bool = False) -> None:
        try:
            await self._stub.RemoveSandbox(
                pb.RemoveSandboxRequest(sandbox_id=sandbox_id, force=force),
                timeout=self.timeout,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def fork(
        self,
        checkpoint_id: str,
        *,
        name: str = "",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
    ) -> AsyncSandbox:
        try:
            resp = await self._stub.ForkSandbox(
                pb.ForkSandboxRequest(
                    checkpoint_id=checkpoint_id,
                    name=name,
                    labels=dict(labels) if labels else {},
                    prewarm_hot_pages=prewarm_hot_pages,
                ),
                timeout=self.timeout,
            )
            return AsyncSandbox(
                self,
                SandboxInfo.from_proto(resp.sandbox),
                fork_us=resp.fork_us,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def fork_batch(
        self,
        checkpoint_id: str,
        count: int,
        *,
        name_prefix: str = "sibling",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
    ) -> list[AsyncSandbox]:
        """Concurrently fork `count` isolated sibling sandboxes from `checkpoint_id`."""
        if count < 0:
            raise ValueError(f"count must be >= 0, got {count}")
        tasks = [
            self.fork(
                checkpoint_id,
                name=f"{name_prefix}-{idx}" if name_prefix else "",
                labels=labels,
                prewarm_hot_pages=prewarm_hot_pages,
            )
            for idx in range(count)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        created: list[AsyncSandbox] = []
        first_err: Exception | None = None
        for item in results:
            if isinstance(item, Exception):
                if first_err is None:
                    first_err = item
            else:
                created.append(item)
        if first_err is not None:
            await asyncio.gather(
                *(sb.remove(force=True) for sb in created),
                return_exceptions=True,
            )
            raise first_err
        return created

    def rollout_pool(
        self,
        checkpoint_id: str,
        *,
        size: int,
        name_prefix: str = "rollout",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
    ) -> AsyncRolloutPool:
        return AsyncRolloutPool(
            self,
            checkpoint_id,
            size=size,
            name_prefix=name_prefix,
            labels=labels,
            prewarm_hot_pages=prewarm_hot_pages,
        )

    async def rollback(self, sandbox_id: str) -> RollbackResult:
        try:
            resp = await self._stub.RollbackSandbox(
                pb.RollbackSandboxRequest(sandbox_id=sandbox_id),
                timeout=self.timeout,
            )
            return RollbackResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def checkpoint(
        self,
        sandbox_id: str,
        *,
        name: str = "",
        labels: Mapping[str, str] | None = None,
    ) -> CheckpointInfo:
        try:
            resp = await self._stub.CreateCheckpoint(
                pb.CreateCheckpointRequest(
                    sandbox_id=sandbox_id,
                    name=name,
                    labels=dict(labels) if labels else {},
                ),
                timeout=self.timeout,
            )
            return CheckpointInfo.from_proto(
                resp.checkpoint, checkpoint_us=resp.checkpoint_us
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def list_checkpoints(
        self,
        *,
        labels: Mapping[str, str] | None = None,
        parent_checkpoint_id: str = "",
        ancestor_checkpoint_id: str = "",
    ) -> list[CheckpointInfo]:
        try:
            resp = await self._stub.ListCheckpoints(
                pb.ListCheckpointsRequest(
                    label_selector=dict(labels) if labels else {},
                    parent_checkpoint_id=parent_checkpoint_id,
                    ancestor_checkpoint_id=ancestor_checkpoint_id,
                ),
                timeout=self.timeout,
            )
            return [CheckpointInfo.from_proto(cp) for cp in resp.checkpoints]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def checkpoint_tree(
        self,
        *,
        labels: Mapping[str, str] | None = None,
        ancestor_checkpoint_id: str = "",
    ) -> list[CheckpointNode]:
        """Fetch checkpoints and assemble them into a hierarchical forest (`C0 -> C1 -> C2`)."""
        return build_checkpoint_tree(
            await self.list_checkpoints(
                labels=labels,
                ancestor_checkpoint_id=ancestor_checkpoint_id,
            )
        )

    async def remove_checkpoint(
        self,
        checkpoint_id: str,
        *,
        force: bool = False,
        recursive: bool = False,
    ) -> list[str]:
        try:
            resp = await self._stub.RemoveCheckpoint(
                pb.RemoveCheckpointRequest(
                    checkpoint_id=checkpoint_id,
                    force=force,
                    recursive=recursive,
                ),
                timeout=self.timeout,
            )
            removed = list(resp.removed_checkpoint_ids)
            return removed if removed else [resp.checkpoint_id]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def run_stream(
        self,
        sandbox_id: str,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> AsyncIterator[RunEvent]:
        if not argv:
            raise ValueError("argv must not be empty")
        rpc_timeout = (
            max(self.timeout or 60.0, (timeout_ms / 1000.0) + 10.0)
            if timeout_ms > 0
            else self.timeout
        )
        try:
            call = self._stub.RunCommand(
                pb.RunCommandRequest(
                    sandbox_id=sandbox_id,
                    argv=list(argv),
                    env=dict(env) if env else {},
                    cwd=cwd,
                    timeout_ms=timeout_ms,
                ),
                timeout=rpc_timeout,
            )
            async for msg in call:
                yield RunEvent.from_proto(msg)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def run(
        self,
        sandbox_id: str,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> RunResult:
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        exit_info = None
        async for event in self.run_stream(
            sandbox_id, argv, cwd=cwd, env=env, timeout_ms=timeout_ms
        ):
            if event.stdout is not None:
                stdout_buf.extend(event.stdout)
            elif event.stderr is not None:
                stderr_buf.extend(event.stderr)
            elif event.exit is not None:
                exit_info = event.exit

        if exit_info is None:
            raise PumiceError("RunCommand stream ended without a terminal CommandExit event")
        return RunResult(
            stdout_bytes=bytes(stdout_buf),
            stderr_bytes=bytes(stderr_buf),
            exit_code=exit_info.exit_code,
            signal=exit_info.signal,
            status=exit_info.status,
            duration_ms=exit_info.duration_ms,
            error_message=exit_info.error_message,
        )

    async def copy_in(
        self,
        sandbox_id: str,
        local_path: str | os.PathLike[str],
        guest_path: str,
    ) -> CopyResult:
        copy_format, mode, payload = await asyncio.to_thread(pack_local_path, local_path)
        return await self._send_copy_in(sandbox_id, guest_path, copy_format, mode, payload)

    async def copy_in_bytes(
        self,
        sandbox_id: str,
        data: bytes,
        guest_path: str,
        *,
        mode: int = 0o644,
    ) -> CopyResult:
        return await self._send_copy_in(
            sandbox_id,
            guest_path,
            pb.COPY_FORMAT_SINGLE_FILE,
            mode,
            data,
        )

    async def _send_copy_in(
        self,
        sandbox_id: str,
        guest_path: str,
        copy_format: int,
        mode: int,
        payload: bytes,
    ) -> CopyResult:
        async def _req_iter():
            for req in iter_copy_to_requests(
                sandbox_id, guest_path, copy_format, mode, payload
            ):
                yield req

        try:
            resp = await self._stub.CopyToSandbox(_req_iter(), timeout=self.timeout)
            return CopyResult(
                bytes_transferred=resp.bytes_transferred,
                files_transferred=resp.files_transferred,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    async def copy_out(
        self,
        sandbox_id: str,
        guest_path: str,
        local_path: str | os.PathLike[str],
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> CopyResult:
        fmt, mode, payload, result = await self._recv_copy_out(
            sandbox_id, guest_path, max_bytes=max_bytes, max_files=max_files
        )
        await asyncio.to_thread(
            write_downloaded_payload,
            local_path,
            fmt,
            mode,
            payload,
            max_bytes=max_bytes or DEFAULT_MAX_COPY_BYTES,
            max_files=max_files or DEFAULT_MAX_COPY_FILES,
        )
        return result

    async def copy_out_bytes(
        self,
        sandbox_id: str,
        guest_path: str,
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> bytes:
        fmt, _mode, payload, _result = await self._recv_copy_out(
            sandbox_id, guest_path, max_bytes=max_bytes, max_files=max_files
        )
        if fmt != pb.COPY_FORMAT_SINGLE_FILE:
            raise PumiceError(
                f"copy_out_bytes expected a single file, but guest path {guest_path!r} returned archive format {fmt}"
            )
        return payload

    async def _recv_copy_out(
        self,
        sandbox_id: str,
        guest_path: str,
        *,
        max_bytes: int,
        max_files: int,
    ) -> tuple[int, int, bytes, CopyResult]:
        try:
            call = self._stub.CopyFromSandbox(
                pb.CopyFromSandboxRequest(
                    sandbox_id=sandbox_id,
                    guest_path=guest_path,
                    format=pb.COPY_FORMAT_UNSPECIFIED,
                    max_bytes=max_bytes,
                    max_files=max_files,
                ),
                timeout=self.timeout,
            )
            header = None
            trailer = None
            buf = bytearray()
            effective_max = max_bytes or DEFAULT_MAX_COPY_BYTES
            async for msg in call:
                which = msg.WhichOneof("payload")
                if which == "header":
                    header = msg.header
                elif which == "chunk":
                    if len(buf) + len(msg.chunk) > effective_max:
                        raise ValueError(
                            f"CopyFromSandbox payload exceeds max_bytes limit ({effective_max})"
                        )
                    buf.extend(msg.chunk)
                elif which == "trailer":
                    trailer = msg.trailer
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

        if header is None:
            raise PumiceError("CopyFromSandbox stream ended without a header")
        result = CopyResult(
            bytes_transferred=trailer.bytes_transferred if trailer else len(buf),
            files_transferred=trailer.files_transferred if trailer else 1,
        )
        return (int(header.format), int(header.mode), bytes(buf), result)

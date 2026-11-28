"""End-to-end UDS gRPC tests for `pumice-py` (sync & async) against an in-process mock server."""

from __future__ import annotations

import io
import tarfile
import threading
from concurrent import futures
from pathlib import Path

import grpc
import pytest

from pumice import (
    AsyncPumiceClient,
    CommandExitStatus,
    InvalidArgumentError,
    PreconditionError,
    PumiceClient,
    SandboxNotFoundError,
    SandboxState,
    resolve_image_assets_dir,
    resolve_socket_path,
)
from pumice._proto.pumice.v1 import sandbox_pb2 as pb
from pumice._proto.pumice.v1 import sandbox_pb2_grpc as pb_grpc
from pumice.archive import extract_tar_safely


class MockSandboxServicer(pb_grpc.SandboxServiceServicer):
    """Thread-safe stateful in-memory `SandboxService` for UDS gRPC testing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_sb = 0
        self._next_cp = 0
        self.sandboxes: dict[str, pb.SandboxInfo] = {}
        self.checkpoints: dict[str, pb.CheckpointInfo] = {}
        self.files: dict[str, dict[str, tuple[int, int, bytes]]] = {}
        self.rollback_calls: dict[str, int] = {}
        self.last_assets_dir: str = ""
        self.fail_fork_after: int | None = None
        self.fork_count = 0

    def GetCapabilities(self, request, context):
        return pb.GetCapabilitiesResponse(
            daemon_version="0.1.0-mock",
            wire_protocol_version=1,
            api_version="pumice.v1",
            host_arch="x86_64",
            kvm_available=True,
            asset_version="mock-v1",
            assets_ready=True,
            default_vcpu_count=2,
            default_mem_size_mib=512,
            default_command_timeout_ms=60_000,
            capabilities=pb.CapabilityFlags(
                warm_base_fork=True,
                in_place_rollback=True,
                virtio_console_shm=True,
                pure_ram_overlay=True,
                file_copy=True,
                mcp_server=True,
            ),
        )

    def CreateSandbox(self, request, context):
        with self._lock:
            self._next_sb += 1
            sb_id = f"sb-{self._next_sb}"
            self.last_assets_dir = request.assets_dir
            info = pb.SandboxInfo(
                id=sb_id,
                name=request.name or sb_id,
                state=pb.SANDBOX_STATE_READY,
                vcpu_count=request.vcpu_count or 2,
                mem_size_mib=request.mem_size_mib or 512,
                labels=dict(request.labels),
            )
            self.sandboxes[sb_id] = info
            self.files[sb_id] = {}
            return pb.CreateSandboxResponse(sandbox=info, boot_us=12_345)

    def GetSandbox(self, request, context):
        with self._lock:
            info = self.sandboxes.get(request.sandbox_id)
            if info is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            return pb.GetSandboxResponse(sandbox=info)

    def ListSandboxes(self, request, context):
        with self._lock:
            out = []
            for info in self.sandboxes.values():
                if request.states and info.state not in request.states:
                    continue
                if request.parent_checkpoint_id and info.parent_checkpoint_id != request.parent_checkpoint_id:
                    continue
                if any(info.labels.get(k) != v for k, v in request.label_selector.items()):
                    continue
                out.append(info)
            return pb.ListSandboxesResponse(sandboxes=out)

    def RemoveSandbox(self, request, context):
        with self._lock:
            sb = self.sandboxes.get(request.sandbox_id)
            if sb is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            del self.sandboxes[request.sandbox_id]
            self.files.pop(request.sandbox_id, None)
            if sb.parent_checkpoint_id and sb.parent_checkpoint_id in self.checkpoints:
                cp = self.checkpoints[sb.parent_checkpoint_id]
                if cp.ref_count > 0:
                    cp.ref_count -= 1
                    anc = cp.parent_checkpoint_id
                    while anc and anc in self.checkpoints:
                        parent = self.checkpoints[anc]
                        if parent.descendant_ref_count > 0:
                            parent.descendant_ref_count -= 1
                        anc = parent.parent_checkpoint_id
            return pb.RemoveSandboxResponse(sandbox_id=request.sandbox_id)

    def CreateCheckpoint(self, request, context):
        with self._lock:
            sb = self.sandboxes.get(request.sandbox_id)
            if sb is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            self._next_cp += 1
            cp_id = f"cp-{self._next_cp}"
            parent_id = sb.parent_checkpoint_id
            depth = 0
            if parent_id and parent_id in self.checkpoints:
                parent = self.checkpoints[parent_id]
                parent.child_count += 1
                depth = parent.depth + 1
            cp = pb.CheckpointInfo(
                id=cp_id,
                name=request.name or cp_id,
                source_sandbox_id=sb.id,
                vcpu_count=sb.vcpu_count,
                mem_size_mib=sb.mem_size_mib,
                memory_file_bytes=64 * 1024 * 1024,
                created_at_unix_ms=1_700_000_000_000 + self._next_cp,
                labels=dict(request.labels),
                asset_version="mock-v1",
                parent_checkpoint_id=parent_id,
                depth=depth,
            )
            self.checkpoints[cp_id] = cp
            return pb.CreateCheckpointResponse(checkpoint=cp, checkpoint_us=9_000)

    def ListCheckpoints(self, request, context):
        with self._lock:
            subtree = None
            if request.ancestor_checkpoint_id:
                subtree = set()
                if request.ancestor_checkpoint_id in self.checkpoints:
                    subtree.add(request.ancestor_checkpoint_id)
                    changed = True
                    while changed:
                        changed = False
                        for cp in self.checkpoints.values():
                            if cp.parent_checkpoint_id in subtree and cp.id not in subtree:
                                subtree.add(cp.id)
                                changed = True
            cps = [
                cp
                for cp in self.checkpoints.values()
                if all(cp.labels.get(k) == v for k, v in request.label_selector.items())
                and (
                    not request.parent_checkpoint_id
                    or cp.parent_checkpoint_id == request.parent_checkpoint_id
                )
                and (subtree is None or cp.id in subtree)
            ]
            cps.sort(key=lambda c: (c.depth, c.created_at_unix_ms, c.id))
            return pb.ListCheckpointsResponse(checkpoints=cps)

    def RemoveCheckpoint(self, request, context):
        with self._lock:
            target = self.checkpoints.get(request.checkpoint_id)
            if target is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown checkpoint {request.checkpoint_id}")
            if target.ref_count > 0:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"checkpoint {request.checkpoint_id} is still in use",
                )
            parent_id = target.parent_checkpoint_id
            if request.recursive:
                order: list[str] = []
                queue = [request.checkpoint_id]
                seen = {request.checkpoint_id}
                while queue:
                    cur = queue.pop(0)
                    order.append(cur)
                    kids = sorted(
                        cp.id for cp in self.checkpoints.values() if cp.parent_checkpoint_id == cur
                    )
                    for kid in kids:
                        if kid not in seen:
                            seen.add(kid)
                            queue.append(kid)
                order.reverse()
                for cid in order:
                    if self.checkpoints[cid].ref_count > 0:
                        context.abort(
                            grpc.StatusCode.FAILED_PRECONDITION,
                            f"checkpoint {request.checkpoint_id} subtree is still in use",
                        )
                for cid in order:
                    del self.checkpoints[cid]
                removed = order
            else:
                if target.child_count > 0:
                    context.abort(
                        grpc.StatusCode.FAILED_PRECONDITION,
                        f"checkpoint {request.checkpoint_id} has child checkpoints",
                    )
                del self.checkpoints[request.checkpoint_id]
                removed = [request.checkpoint_id]
            if parent_id and parent_id in self.checkpoints:
                self.checkpoints[parent_id].child_count = max(
                    0, self.checkpoints[parent_id].child_count - 1
                )
            return pb.RemoveCheckpointResponse(
                checkpoint_id=request.checkpoint_id,
                removed_checkpoint_ids=removed,
            )

    def ForkSandbox(self, request, context):
        with self._lock:
            cp = self.checkpoints.get(request.checkpoint_id)
            if cp is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown checkpoint {request.checkpoint_id}")
            if self.fail_fork_after is not None and self.fork_count >= self.fail_fork_after:
                context.abort(grpc.StatusCode.FAILED_PRECONDITION, "simulated fork capacity failure")
            cp.ref_count += 1
            anc = cp.parent_checkpoint_id
            while anc and anc in self.checkpoints:
                parent = self.checkpoints[anc]
                parent.descendant_ref_count += 1
                anc = parent.parent_checkpoint_id
            self.fork_count += 1
            self._next_sb += 1
            sb_id = f"sb-fork-{self._next_sb}"
            info = pb.SandboxInfo(
                id=sb_id,
                name=request.name or sb_id,
                state=pb.SANDBOX_STATE_READY,
                parent_checkpoint_id=cp.id,
                epoch_id=0,
                vcpu_count=cp.vcpu_count,
                mem_size_mib=cp.mem_size_mib,
                labels=dict(request.labels),
            )
            self.sandboxes[sb_id] = info
            self.files[sb_id] = {}
            return pb.ForkSandboxResponse(sandbox=info, fork_us=1_500)

    def RollbackSandbox(self, request, context):
        with self._lock:
            info = self.sandboxes.get(request.sandbox_id)
            if info is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            if not info.parent_checkpoint_id:
                context.abort(
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "cannot rollback cold sandbox without parent checkpoint",
                )
            updated = pb.SandboxInfo()
            updated.CopyFrom(info)
            updated.epoch_id += 1
            updated.rollback_count += 1
            updated.last_rollback_us = 650
            self.sandboxes[request.sandbox_id] = updated
            self.files[request.sandbox_id] = {}
            self.rollback_calls[request.sandbox_id] = self.rollback_calls.get(request.sandbox_id, 0) + 1
            return pb.RollbackSandboxResponse(
                sandbox=updated,
                epoch_id=updated.epoch_id,
                dirty_pages_discarded=128,
                rollback_us=650,
            )

    def RunCommand(self, request, context):
        with self._lock:
            if request.sandbox_id not in self.sandboxes:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            if not request.argv:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "argv must not be empty")
            file_count = len(self.files.get(request.sandbox_id, {}))

        joined = " ".join(request.argv)
        env_part = ",".join(f"{k}={v}" for k, v in sorted(request.env.items()))
        out = f"sb={request.sandbox_id};cwd={request.cwd};env={env_part};files={file_count};cmd={joined}\n"
        yield pb.RunCommandEvent(seq=1, stdout=out.encode("utf-8"))
        if request.argv[0] == "fail":
            yield pb.RunCommandEvent(seq=2, stderr=b"boom\n")
            yield pb.RunCommandEvent(
                seq=3,
                exit=pb.CommandExit(
                    exit_code=42,
                    status=pb.COMMAND_EXIT_STATUS_EXITED,
                    duration_ms=2,
                ),
            )
        else:
            yield pb.RunCommandEvent(
                seq=2,
                exit=pb.CommandExit(
                    exit_code=0,
                    status=pb.COMMAND_EXIT_STATUS_EXITED,
                    duration_ms=1,
                ),
            )

    def CopyToSandbox(self, request_iterator, context):
        header = None
        buf = bytearray()
        for msg in request_iterator:
            which = msg.WhichOneof("payload")
            if which == "header":
                header = msg.header
            elif which == "chunk":
                buf.extend(msg.chunk)
        if header is None:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "missing header")
        with self._lock:
            if header.sandbox_id not in self.sandboxes:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {header.sandbox_id}")
            self.files[header.sandbox_id][header.guest_path] = (
                int(header.format),
                int(header.mode),
                bytes(buf),
            )
        return pb.CopyToSandboxResponse(bytes_transferred=len(buf), files_transferred=1)

    def CopyFromSandbox(self, request, context):
        with self._lock:
            sb_files = self.files.get(request.sandbox_id)
            if sb_files is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            entry = sb_files.get(request.guest_path)
            if entry is None:
                context.abort(grpc.StatusCode.NOT_FOUND, f"missing guest file {request.guest_path}")
            fmt, mode, data = entry
        yield pb.CopyFromSandboxResponse(
            header=pb.CopyFromSandboxHeader(format=fmt, total_bytes=len(data), mode=mode)
        )
        for i in range(0, len(data), 16):
            yield pb.CopyFromSandboxResponse(chunk=data[i : i + 16])
        yield pb.CopyFromSandboxResponse(
            trailer=pb.CopyFromSandboxTrailer(bytes_transferred=len(data), files_transferred=1)
        )


@pytest.fixture()
def mock_uds_server(tmp_path: Path):
    sock_path = tmp_path / "pumiced.sock"
    servicer = MockSandboxServicer()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_SandboxServiceServicer_to_server(servicer, server)
    server.add_insecure_port(f"unix://{sock_path}")
    server.start()
    try:
        yield sock_path, servicer
    finally:
        server.stop(grace=0)


def test_sync_client_full_lifecycle_and_copy(mock_uds_server, tmp_path: Path):
    sock_path, servicer = mock_uds_server
    # Create a fake imported image directory to verify `image=` resolution.
    images_dir = tmp_path / "images"
    img_dir = images_dir / "py312"
    img_dir.mkdir(parents=True)
    (img_dir / "manifest.json").write_text("{}", encoding="utf-8")

    with PumiceClient(sock_path) as client:
        caps = client.capabilities()
        assert caps.kvm_available is True
        assert caps.capabilities.in_place_rollback is True

        with client.create(name="base", image="py312", images_dir=images_dir) as base:
            assert servicer.last_assets_dir == str(img_dir)
            assert base.boot_us == 12_345

            # Cold sandbox rollback should map to PreconditionError.
            with pytest.raises(PreconditionError):
                base.rollback()

            cp = base.checkpoint(name="base-c0", labels={"suite": "swe"})
            assert cp.id == "cp-1"
            assert len(client.list_checkpoints(labels={"suite": "swe"})) == 1

            with client.fork(cp.id, name="worker-1") as sb:
                res = sb.run(["echo", "hello"], cwd="/testbed", env={"K": "V"})
                assert res.ok
                assert "cwd=/testbed" in res.stdout
                assert "env=K=V" in res.stdout

                fail_res = sb.run(["fail"])
                assert not fail_res.ok
                assert fail_res.exit_code == 42
                assert fail_res.stderr == "boom\n"
                assert fail_res.status == CommandExitStatus.EXITED

                # Copy bytes in & out.
                sb.copy_in_bytes(b"patch-data-123", "/testbed/patch.diff", mode=0o640)
                assert sb.copy_out_bytes("/testbed/patch.diff") == b"patch-data-123"

                # Copy directory in & out via tar.gz roundtrip.
                src_dir = tmp_path / "upload_dir"
                (src_dir / "sub").mkdir(parents=True)
                (src_dir / "sub" / "a.txt").write_text("alpha", encoding="utf-8")
                sb.copy_in(src_dir, "/testbed/pkg")

                dst_dir = tmp_path / "download_dir"
                sb.copy_out("/testbed/pkg", dst_dir)
                assert (dst_dir / "sub" / "a.txt").read_text(encoding="utf-8") == "alpha"

                # In-place rollback discards guest files and increments epoch.
                rb = sb.rollback()
                assert rb.epoch_id == 1
                assert rb.rollback_us == 650
                assert sb.info.rollback_count == 1
                with pytest.raises(SandboxNotFoundError):
                    sb.copy_out_bytes("/testbed/patch.diff")

        assert client.list() == []
        client.remove_checkpoint(cp.id)
        assert client.list_checkpoints() == []

        with pytest.raises(SandboxNotFoundError):
            client.get("sb-does-not-exist")


def test_sync_rollout_pool_and_partial_fork_cleanup(mock_uds_server):
    sock_path, servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        base = client.create(name="base")
        cp = base.checkpoint(name="c0")
        base.remove()

        with client.rollout_pool(cp.id, size=3) as pool:
            assert len(pool.sandboxes) == 3

            def run_task(sb, idx: int) -> tuple[int, str]:
                sb.copy_in_bytes(f"item-{idx}".encode(), "/tmp/state")
                res = sb.run(["task", str(idx)])
                return idx, res.stdout.strip()

            results = pool.map(run_task, range(9), rollback_between=True)
            assert [r[0] for r in results] == list(range(9))
            # Every task ran on a clean sandbox (rolled back after previous task).
            assert all("files=1;" in r[1] for r in results)
            assert sum(servicer.rollback_calls.values()) == 9

        # Pool exit tore down all siblings cleanly.
        assert client.list() == []

        # Partial fork failure tears down siblings already created in that batch.
        servicer.fork_count = 0
        servicer.fail_fork_after = 2
        with pytest.raises(PreconditionError):
            client.fork_batch(cp.id, 4)
        assert client.list() == []


@pytest.mark.asyncio
async def test_async_client_and_rollout_pool(mock_uds_server):
    sock_path, servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        caps = await client.capabilities()
        assert caps.api_version == "pumice.v1"

        async with await client.create(name="async-base") as base:
            cp = await base.checkpoint(name="async-c0")

        async with client.rollout_pool(cp.id, size=4) as pool:
            async def rollout(sb, idx: int) -> tuple[int, str]:
                await sb.copy_in_bytes(f"async-{idx}".encode(), "/tmp/in")
                res = await sb.run(["eval", str(idx)])
                return idx, res.stdout.strip()

            out = await pool.map(rollout, range(12), rollback_between=True)
            assert [r[0] for r in out] == list(range(12))
            assert all("files=1;" in r[1] for r in out)
            assert sum(servicer.rollback_calls.values()) == 12

        assert await client.list() == []


def test_archive_extract_rejects_traversal_and_escaping_symlinks(tmp_path: Path):
    def build_tar(members: list[tuple[str, bytes | None, str | None]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, content, sym_target in members:
                ti = tarfile.TarInfo(name=name)
                if sym_target is not None:
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = sym_target
                    tf.addfile(ti)
                else:
                    assert content is not None
                    ti.size = len(content)
                    tf.addfile(ti, io.BytesIO(content))
        return buf.getvalue()

    bad_traversal = build_tar([("../escape.txt", b"evil", None)])
    with pytest.raises(ValueError, match="traversal"):
        extract_tar_safely(
            bad_traversal,
            tmp_path / "out1",
            tar_mode="r:gz",
            max_bytes=1024 * 1024,
            max_files=100,
        )

    bad_symlink = build_tar([("link", None, "../../etc/passwd")])
    with pytest.raises(ValueError, match="escapes"):
        extract_tar_safely(
            bad_symlink,
            tmp_path / "out2",
            tar_mode="r:gz",
            max_bytes=1024 * 1024,
            max_files=100,
        )


def test_path_resolution_precedence(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("PUMICE_SOCKET", str(tmp_path / "env.sock"))
    assert resolve_socket_path() == tmp_path / "env.sock"
    assert resolve_socket_path(tmp_path / "explicit.sock") == tmp_path / "explicit.sock"

    images_dir = tmp_path / "imgs"
    (images_dir / "alpine").mkdir(parents=True)
    (images_dir / "alpine" / "manifest.json").write_text("{}", encoding="utf-8")
    assert resolve_image_assets_dir("alpine", images_dir=images_dir) == images_dir / "alpine"

    with pytest.raises(ValueError):
        resolve_image_assets_dir("../escape", images_dir=images_dir)
    with pytest.raises(ValueError):
        resolve_image_assets_dir("-leading-dash", images_dir=images_dir)
    with pytest.raises(FileNotFoundError):
        resolve_image_assets_dir("missing", images_dir=images_dir)


def test_rollout_pool_fault_handling_no_deadlock_and_closed_guard():
    import time

    from pumice.client import RolloutPool

    class FaultySB:
        def __init__(self, idx: int, *, fail_rb: bool = True) -> None:
            self.id = f"sb-{idx}"
            self.fail_rb = fail_rb
            self.removed = False

        def rollback(self) -> None:
            if self.fail_rb:
                raise RuntimeError(f"vmm crashed on {self.id}")

        def remove(self, *, force: bool = True) -> None:
            self.removed = True

    class FakeClient:
        def __init__(self) -> None:
            self.created: list[FaultySB] = []

        def fork_batch(self, cp: str, count: int, **kwargs):
            sbs = [FaultySB(i) for i in range(count)]
            self.created.extend(sbs)
            return sbs

    # 1. All siblings failing rollback must fail fast without deadlocking and clean up broken VMs.
    fake = FakeClient()
    pool = RolloutPool(fake, "cp-1", size=2)  # type: ignore[arg-type]
    pool.start()
    with pytest.raises(RuntimeError, match="vmm crashed"):
        pool.map(lambda sb, x: time.sleep(0.01) or x, [1, 2, 3, 4], rollback_between=True)
    assert pool.sandboxes == []
    assert all(sb.removed for sb in fake.created)

    # 2. If both `fn` and `rollback` raise, `fn`'s original exception must not be masked.
    fake2 = FakeClient()
    pool2 = RolloutPool(fake2, "cp-1", size=1)  # type: ignore[arg-type]
    pool2.start()

    def failing_fn(sb, item):
        raise ValueError(f"bad task {item}")

    with pytest.raises(ValueError, match="bad task"):
        pool2.map(failing_fn, [1, 2], rollback_between=True)
    assert all(sb.removed for sb in fake2.created)

    # 3. Closed pool rejects `start()` and `map()` instead of leaking new sandboxes.
    pool2.close()
    with pytest.raises(RuntimeError, match="closed"):
        pool2.start()
    with pytest.raises(RuntimeError, match="closed"):
        pool2.map(lambda sb, x: x, [1])


@pytest.mark.asyncio
async def test_async_rollout_pool_fault_handling_no_leaked_tasks():
    import asyncio

    from pumice.aio import AsyncRolloutPool

    class FaultyAsyncSB:
        def __init__(self, idx: int) -> None:
            self.id = f"asb-{idx}"
            self.removed = False

        async def rollback(self) -> None:
            raise RuntimeError(f"async vmm crashed on {self.id}")

        async def remove(self, *, force: bool = True) -> None:
            self.removed = True

    class FakeAsyncClient:
        def __init__(self) -> None:
            self.created: list[FaultyAsyncSB] = []

        async def fork_batch(self, cp: str, count: int, **kwargs):
            sbs = [FaultyAsyncSB(i) for i in range(count)]
            self.created.extend(sbs)
            return sbs

    fake = FakeAsyncClient()
    pool = AsyncRolloutPool(fake, "cp-1", size=2)  # type: ignore[arg-type]
    await pool.start()
    with pytest.raises(RuntimeError, match="async vmm crashed"):
        await pool.map(
            lambda sb, x: asyncio.sleep(0.01),
            [1, 2, 3, 4],
            rollback_between=True,
        )
    # Zero background tasks leaked awaiting an empty queue.
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert pending == []
    assert pool.sandboxes == []
    assert all(sb.removed for sb in fake.created)

    # Closed async pool rejects reuse.
    await pool.close()
    with pytest.raises(RuntimeError, match="closed"):
        await pool.map(lambda sb, x: asyncio.sleep(0), [1])


def test_sandbox_remove_retries_after_failed_remove(mock_uds_server):
    sock_path, _servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        sb = client.create(name="retry-rm")
        orig_remove = client.remove
        calls: list[bool] = []

        def flaky_remove(sandbox_id: str, *, force: bool = False) -> None:
            calls.append(force)
            if not force:
                raise PreconditionError("busy")
            orig_remove(sandbox_id, force=True)

        client.remove = flaky_remove  # type: ignore[method-assign]
        with pytest.raises(PreconditionError):
            sb.remove(force=False)
        # Subsequent forced remove (e.g. context manager exit) must still execute!
        sb.remove(force=True)
        assert calls == [False, True]
        assert client.list() == []


def test_archive_nested_hardlink_and_symlink_dir_packing(tmp_path: Path):
    from pumice.archive import pack_local_path

    # 1. Nested hardlink (`sub/b.txt` -> `sub/a.txt` relative to archive root) + self-hardlink.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("sub/a.txt")
        data = b"hardlink-body"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

        hl = tarfile.TarInfo("sub/b.txt")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "sub/a.txt"
        tf.addfile(hl)

        self_hl = tarfile.TarInfo("sub/a.txt")
        self_hl.type = tarfile.LNKTYPE
        self_hl.linkname = "sub/a.txt"
        tf.addfile(self_hl)

    out_dir = tmp_path / "hardlink-out"
    extract_tar_safely(
        buf.getvalue(),
        out_dir,
        tar_mode="r:gz",
        max_bytes=1024 * 1024,
        max_files=100,
    )
    assert (out_dir / "sub/a.txt").read_bytes() == b"hardlink-body"
    assert (out_dir / "sub/b.txt").read_bytes() == b"hardlink-body"
    assert (out_dir / "sub/a.txt").stat().st_ino == (out_dir / "sub/b.txt").stat().st_ino

    # 2. Packing a top-level symlink to a file follows it; packing a dir preserves symlinked subdirs.
    real_file = tmp_path / "real.txt"
    real_file.write_bytes(b"followed")
    top_link = tmp_path / "link.txt"
    top_link.symlink_to(real_file)
    fmt, _mode, payload = pack_local_path(top_link)
    assert fmt == pb.COPY_FORMAT_SINGLE_FILE
    assert payload == b"followed"

    src_dir = tmp_path / "pkg"
    (src_dir / "real_sub").mkdir(parents=True)
    (src_dir / "real_sub" / "x.txt").write_text("hi", encoding="utf-8")
    (src_dir / "alias_sub").symlink_to("real_sub")
    fmt_d, _mode_d, tar_bytes = pack_local_path(src_dir)
    assert fmt_d == pb.COPY_FORMAT_TAR_GZ
    re_out = tmp_path / "pkg-out"
    extract_tar_safely(
        tar_bytes,
        re_out,
        tar_mode="r:gz",
        max_bytes=1024 * 1024,
        max_files=100,
    )
    assert (re_out / "alias_sub").is_symlink()
    assert (re_out / "alias_sub" / "x.txt").read_text(encoding="utf-8") == "hi"


def test_sync_multilevel_checkpoint_tree_and_recursive_gc(mock_uds_server):
    sock_path, _servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        with client.create(name="base") as sb0:
            c0 = sb0.checkpoint(name="c0")
            assert c0.parent_checkpoint_id == ""
            assert c0.depth == 0

            with client.fork(c0.id, name="f1") as sb1:
                c1 = sb1.checkpoint(name="c1")
                assert c1.parent_checkpoint_id == c0.id
                assert c1.depth == 1

                with client.fork(c1.id, name="f2") as sb2:
                    c2 = sb2.checkpoint(name="c2")
                    assert c2.parent_checkpoint_id == c1.id
                    assert c2.depth == 2

                    # Live sandbox forked from C2 blocks recursive GC on C0 and C1.
                    with client.fork(c2.id, name="f3"):
                        roots = client.checkpoint_tree()
                        assert len(roots) == 1
                        assert roots[0].id == c0.id
                        assert roots[0].checkpoint.child_count == 1
                        assert roots[0].checkpoint.descendant_ref_count >= 2
                        assert len(roots[0].children) == 1
                        assert roots[0].children[0].id == c1.id
                        assert roots[0].children[0].children[0].id == c2.id

                        with pytest.raises(PreconditionError):
                            client.remove_checkpoint(c0.id, recursive=True)

            # Direct-parent and ancestor-subtree filters.
            assert [cp.id for cp in client.list_checkpoints(parent_checkpoint_id=c0.id)] == [c1.id]
            assert [cp.id for cp in client.list_checkpoints(ancestor_checkpoint_id=c1.id)] == [
                c1.id,
                c2.id,
            ]

            # Non-recursive removal of parent C0 must fail while children exist.
            with pytest.raises(PreconditionError):
                client.remove_checkpoint(c0.id)

            # Recursive removal removes leaves first: [c2, c1, c0].
            removed = client.remove_checkpoint(c0.id, recursive=True)
            assert removed == [c2.id, c1.id, c0.id]
            assert client.list_checkpoints() == []


@pytest.mark.asyncio
async def test_async_multilevel_checkpoint_tree_and_recursive_gc(mock_uds_server):
    sock_path, _servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        async with await client.create(name="async-base") as sb0:
            c0 = await sb0.checkpoint(name="c0")
            async with await client.fork(c0.id) as sb1:
                c1 = await sb1.checkpoint(name="c1")
                async with await client.fork(c1.id) as sb2:
                    c2 = await sb2.checkpoint(name="c2")

            tree = await client.checkpoint_tree(ancestor_checkpoint_id=c0.id)
            assert len(tree) == 1
            assert tree[0].id == c0.id
            assert tree[0].children[0].id == c1.id
            assert tree[0].children[0].children[0].id == c2.id

            removed = await client.remove_checkpoint(c0.id, recursive=True)
            assert removed == [c2.id, c1.id, c0.id]
            assert await client.list_checkpoints() == []


def test_build_checkpoint_tree_preserves_cycles_and_self_parent():
    from pumice import CheckpointInfo, build_checkpoint_tree

    def _cp(cp_id: str, parent: str, ts: int) -> CheckpointInfo:
        return CheckpointInfo(
            id=cp_id,
            name=cp_id,
            source_sandbox_id="sb-1",
            vcpu_count=1,
            mem_size_mib=256,
            memory_file_bytes=1,
            created_at_unix_ms=ts,
            ref_count=0,
            parent_checkpoint_id=parent,
        )

    forest = build_checkpoint_tree(
        [
            _cp("cp-self", "cp-self", 10),
            _cp("cp-a", "cp-b", 20),
            _cp("cp-b", "cp-a", 30),
        ]
    )

    seen: list[str] = []

    def _collect(nodes):
        for n in nodes:
            seen.append(n.id)
            _collect(n.children)

    _collect(forest)
    assert sorted(seen) == ["cp-a", "cp-b", "cp-self"]

"""Live `/dev/kvm` end-to-end test for `pumice-py` against a running `pumiced` daemon.

Skipped unless `PUMICE_LIVE_SOCKET` and `PUMICE_LIVE_CHECKPOINT` are set.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pumice import AsyncPumiceClient, PumiceClient

LIVE_SOCKET = os.environ.get("PUMICE_LIVE_SOCKET", "")
LIVE_CHECKPOINT = os.environ.get("PUMICE_LIVE_CHECKPOINT", "")
EXPECTED_ENV_KEY = os.environ.get("PUMICE_LIVE_ENV_KEY", "")
EXPECTED_ENV_VAL = os.environ.get("PUMICE_LIVE_ENV_VAL", "")
EXPECTED_WORKDIR = os.environ.get("PUMICE_LIVE_WORKDIR", "")
EXPECTED_TOOL = os.environ.get("PUMICE_LIVE_TOOL", "")

pytestmark = pytest.mark.skipif(
    not (LIVE_SOCKET and LIVE_CHECKPOINT),
    reason="set PUMICE_LIVE_SOCKET and PUMICE_LIVE_CHECKPOINT to run live KVM SDK test",
)


def test_live_kvm_sync_oci_metadata_copy_and_rollout_pool(tmp_path: Path):
    with PumiceClient(LIVE_SOCKET) as client:
        caps = client.capabilities()
        assert caps.kvm_available is True

        with client.fork(LIVE_CHECKPOINT, name="py-sync-check") as sb:
            # Verify baked OCI WORKDIR, ENV, and PATH from the imported image.
            if EXPECTED_WORKDIR:
                pwd = sb.run(["/bin/pwd"])
                assert pwd.ok, pwd.stderr
                assert pwd.stdout.strip() == EXPECTED_WORKDIR
            if EXPECTED_ENV_KEY:
                env_res = sb.run(["/bin/sh", "-c", f'printf "%s" "${{{EXPECTED_ENV_KEY}}}"'])
                assert env_res.ok, env_res.stderr
                assert env_res.stdout == EXPECTED_ENV_VAL
            if EXPECTED_TOOL:
                tool_res = sb.run([EXPECTED_TOOL])
                assert tool_res.ok, tool_res.stderr
                assert "oci-tool-ok" in tool_res.stdout

            # Copy bytes in & out, plus full directory tar.gz roundtrip, mutate guest FS,
            # rollback in place, and verify invariance!
            sb.copy_in_bytes(b"hello-from-pumice-py\n", "/tmp/sdk-test.txt")
            assert sb.copy_out_bytes("/tmp/sdk-test.txt") == b"hello-from-pumice-py\n"

            src_dir = tmp_path / "dir-in"
            (src_dir / "nested").mkdir(parents=True)
            (src_dir / "nested" / "note.txt").write_text("dir-roundtrip-ok\n", encoding="utf-8")
            (src_dir / "link.txt").symlink_to("nested/note.txt")
            sb.copy_in(src_dir, "/tmp/sdk-dir")

            dst_dir = tmp_path / "dir-out"
            sb.copy_out("/tmp/sdk-dir", dst_dir)
            assert (dst_dir / "nested" / "note.txt").read_text(encoding="utf-8") == "dir-roundtrip-ok\n"
            assert (dst_dir / "link.txt").is_symlink()

            rb = sb.rollback()
            assert rb.epoch_id >= 1
            check = sb.run(["/bin/sh", "-c", "test ! -e /tmp/sdk-test.txt && test ! -e /tmp/sdk-dir && echo clean"])
            assert check.ok, check.stderr
            assert check.stdout.strip() == "clean"

        # Sync RolloutPool: 2 siblings running 6 tasks with rollback between tasks.
        with client.rollout_pool(LIVE_CHECKPOINT, size=2) as pool:
            def eval_task(sb, task_id: int) -> tuple[int, str]:
                marker = f"/tmp/task-marker"
                res = sb.run(
                    [
                        "/bin/sh",
                        "-c",
                        f"test ! -e {marker} && echo task-{task_id} > {marker} && cat {marker}",
                    ]
                )
                assert res.ok, f"task {task_id} failed: {res.stderr}"
                return task_id, res.stdout.strip()

            out = pool.map(eval_task, range(6), rollback_between=True)
            assert out == [(i, f"task-{i}") for i in range(6)]


@pytest.mark.asyncio
async def test_live_kvm_async_rollout_pool():
    async with AsyncPumiceClient(LIVE_SOCKET) as client:
        async with client.rollout_pool(LIVE_CHECKPOINT, size=3) as pool:
            async def rollout(sb, idx: int) -> tuple[int, str]:
                res = await sb.run(
                    [
                        "/bin/sh",
                        "-c",
                        f"test ! -e /tmp/async-dirty && echo a-{idx} > /tmp/async-dirty && cat /tmp/async-dirty",
                    ]
                )
                assert res.ok, f"async rollout {idx} failed: {res.stderr}"
                return idx, res.stdout.strip()

            results = await pool.map(rollout, range(9), rollback_between=True)
            assert results == [(i, f"a-{i}") for i in range(9)]

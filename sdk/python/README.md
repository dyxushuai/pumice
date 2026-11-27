# `pumice-py`

Thin synchronous and asynchronous Python gRPC SDK for the Pumice microVM fork/rollback sandbox engine (`pumiced`).

## Installation (local editable)

```bash
cd sdk/python
uv pip install -e ".[dev]"
```

## Quick Start (Sync — SWE-bench / RL Rollouts)

```python
from pumice import PumiceClient

with PumiceClient() as client:
    # Fork from a warm C0 baseline (e.g. captured via `pumice image import <oci> --warm`)
    with client.rollout_pool(checkpoint_id="cp-...", size=8) as pool:
        def evaluate(sb, patch_bytes: bytes) -> bool:
            sb.copy_in_bytes(patch_bytes, "/testbed/patch.diff")
            sb.run(["git", "apply", "/testbed/patch.diff"])
            res = sb.run(["pytest", "-q"])
            return res.ok

        # Each sibling is rolled back in place (<1 ms VMM rollback) between patches
        passed = pool.map(evaluate, patches, rollback_between=True)
```

## Quick Start (Async)

```python
import asyncio
from pumice import AsyncPumiceClient

async def main() -> None:
    async with AsyncPumiceClient() as client:
        async with client.rollout_pool("cp-...", size=16) as pool:
            async def rollout(sb, prompt_id: int) -> str:
                res = await sb.run(["/bin/echo", f"rollout-{prompt_id}"])
                return res.stdout.strip()

            outputs = await pool.map(rollout, range(64))
            print(len(outputs))

asyncio.run(main())
```

## Regenerating Protobuf Stubs

```bash
sdk/python/scripts/gen_proto.sh
```

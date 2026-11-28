"""Typed Python domain models converted from `pumice.v1` protobuf messages."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import IntEnum

from pumice._proto.pumice.v1 import sandbox_pb2 as pb


class SandboxState(IntEnum):
    UNSPECIFIED = pb.SANDBOX_STATE_UNSPECIFIED
    STARTING = pb.SANDBOX_STATE_STARTING
    READY = pb.SANDBOX_STATE_READY
    RUNNING = pb.SANDBOX_STATE_RUNNING
    CHECKPOINTING = pb.SANDBOX_STATE_CHECKPOINTING
    ROLLING_BACK = pb.SANDBOX_STATE_ROLLING_BACK
    STOPPING = pb.SANDBOX_STATE_STOPPING
    STOPPED = pb.SANDBOX_STATE_STOPPED
    FAILED = pb.SANDBOX_STATE_FAILED


class CommandExitStatus(IntEnum):
    UNSPECIFIED = pb.COMMAND_EXIT_STATUS_UNSPECIFIED
    EXITED = pb.COMMAND_EXIT_STATUS_EXITED
    SIGNALED = pb.COMMAND_EXIT_STATUS_SIGNALED
    CANCELLED = pb.COMMAND_EXIT_STATUS_CANCELLED
    TIMED_OUT = pb.COMMAND_EXIT_STATUS_TIMED_OUT
    SPAWN_ERROR = pb.COMMAND_EXIT_STATUS_SPAWN_ERROR


@dataclass(frozen=True, slots=True)
class CapabilityFlags:
    warm_base_fork: bool
    in_place_rollback: bool
    virtio_console_shm: bool
    pure_ram_overlay: bool
    file_copy: bool
    mcp_server: bool
    user_space_network: bool
    interactive_pty: bool
    workspace_cow: bool

    @classmethod
    def from_proto(cls, msg: pb.CapabilityFlags) -> CapabilityFlags:
        return cls(
            warm_base_fork=msg.warm_base_fork,
            in_place_rollback=msg.in_place_rollback,
            virtio_console_shm=msg.virtio_console_shm,
            pure_ram_overlay=msg.pure_ram_overlay,
            file_copy=msg.file_copy,
            mcp_server=msg.mcp_server,
            user_space_network=msg.user_space_network,
            interactive_pty=msg.interactive_pty,
            workspace_cow=msg.workspace_cow,
        )


@dataclass(frozen=True, slots=True)
class Capabilities:
    daemon_version: str
    wire_protocol_version: int
    api_version: str
    host_arch: str
    kvm_available: bool
    asset_version: str
    assets_ready: bool
    default_vcpu_count: int
    default_mem_size_mib: int
    default_command_timeout_ms: int
    capabilities: CapabilityFlags

    @classmethod
    def from_proto(cls, msg: pb.GetCapabilitiesResponse) -> Capabilities:
        return cls(
            daemon_version=msg.daemon_version,
            wire_protocol_version=msg.wire_protocol_version,
            api_version=msg.api_version,
            host_arch=msg.host_arch,
            kvm_available=msg.kvm_available,
            asset_version=msg.asset_version,
            assets_ready=msg.assets_ready,
            default_vcpu_count=msg.default_vcpu_count,
            default_mem_size_mib=msg.default_mem_size_mib,
            default_command_timeout_ms=msg.default_command_timeout_ms,
            capabilities=CapabilityFlags.from_proto(msg.capabilities),
        )


@dataclass(frozen=True, slots=True)
class SandboxInfo:
    id: str
    name: str
    state: SandboxState
    parent_checkpoint_id: str
    epoch_id: int
    vcpu_count: int
    mem_size_mib: int
    created_at_unix_ms: int
    labels: dict[str, str] = field(default_factory=dict)
    vmm_pid: int = 0
    exit_reason: str = ""
    serial_log_tail: str = ""
    rollback_count: int = 0
    last_rollback_us: int = 0

    @classmethod
    def from_proto(cls, msg: pb.SandboxInfo) -> SandboxInfo:
        return cls(
            id=msg.id,
            name=msg.name,
            state=SandboxState(msg.state),
            parent_checkpoint_id=msg.parent_checkpoint_id,
            epoch_id=msg.epoch_id,
            vcpu_count=msg.vcpu_count,
            mem_size_mib=msg.mem_size_mib,
            created_at_unix_ms=msg.created_at_unix_ms,
            labels=dict(msg.labels),
            vmm_pid=msg.vmm_pid,
            exit_reason=msg.exit_reason,
            serial_log_tail=msg.serial_log_tail,
            rollback_count=msg.rollback_count,
            last_rollback_us=msg.last_rollback_us,
        )


@dataclass(frozen=True, slots=True)
class CheckpointInfo:
    id: str
    name: str
    source_sandbox_id: str
    vcpu_count: int
    mem_size_mib: int
    memory_file_bytes: int
    created_at_unix_ms: int
    ref_count: int
    labels: dict[str, str] = field(default_factory=dict)
    asset_version: str = ""
    checkpoint_us: int = 0
    parent_checkpoint_id: str = ""
    depth: int = 0
    child_count: int = 0
    descendant_ref_count: int = 0

    @classmethod
    def from_proto(
        cls, msg: pb.CheckpointInfo, *, checkpoint_us: int = 0
    ) -> CheckpointInfo:
        return cls(
            id=msg.id,
            name=msg.name,
            source_sandbox_id=msg.source_sandbox_id,
            vcpu_count=msg.vcpu_count,
            mem_size_mib=msg.mem_size_mib,
            memory_file_bytes=msg.memory_file_bytes,
            created_at_unix_ms=msg.created_at_unix_ms,
            ref_count=msg.ref_count,
            labels=dict(msg.labels),
            asset_version=msg.asset_version,
            checkpoint_us=checkpoint_us,
            parent_checkpoint_id=msg.parent_checkpoint_id,
            depth=msg.depth,
            child_count=msg.child_count,
            descendant_ref_count=msg.descendant_ref_count,
        )


@dataclass(frozen=True, slots=True)
class CheckpointNode:
    """Tree node representing a checkpoint and its ordered direct child checkpoints."""

    checkpoint: CheckpointInfo
    children: tuple[CheckpointNode, ...] = ()

    @property
    def id(self) -> str:
        return self.checkpoint.id


def build_checkpoint_tree(checkpoints: Sequence[CheckpointInfo]) -> list[CheckpointNode]:
    """Assemble a deterministic forest of [`CheckpointNode`]s from a flat checkpoint list."""
    by_id: dict[str, CheckpointInfo] = {cp.id: cp for cp in checkpoints}
    children_map: dict[str, list[CheckpointInfo]] = {}
    roots: list[CheckpointInfo] = []

    for cp in checkpoints:
        if (
            cp.parent_checkpoint_id
            and cp.parent_checkpoint_id != cp.id
            and cp.parent_checkpoint_id in by_id
        ):
            children_map.setdefault(cp.parent_checkpoint_id, []).append(cp)
        else:
            roots.append(cp)

    def _sort_key(cp: CheckpointInfo) -> tuple[int, str]:
        return (cp.created_at_unix_ms, cp.id)

    roots.sort(key=_sort_key)
    for kids in children_map.values():
        kids.sort(key=_sort_key)

    visited: set[str] = set()

    def _build(cp: CheckpointInfo) -> CheckpointNode:
        visited.add(cp.id)
        built_children = tuple(
            _build(kid) for kid in children_map.get(cp.id, ()) if kid.id not in visited
        )
        return CheckpointNode(checkpoint=cp, children=built_children)

    forest = [_build(root) for root in roots if root.id not in visited]

    # Fallback pass so disconnected parent cycles (e.g., corrupted A -> B -> A metadata)
    # are preserved deterministically rather than silently dropped.
    remaining = sorted(
        (cp for cp in checkpoints if cp.id not in visited),
        key=_sort_key,
    )
    for cp in remaining:
        if cp.id not in visited:
            forest.append(_build(cp))

    return forest


@dataclass(frozen=True, slots=True)
class CommandExit:
    exit_code: int
    signal: int
    status: CommandExitStatus
    duration_ms: int
    error_message: str = ""

    @classmethod
    def from_proto(cls, msg: pb.CommandExit) -> CommandExit:
        return cls(
            exit_code=msg.exit_code,
            signal=msg.signal,
            status=CommandExitStatus(msg.status),
            duration_ms=msg.duration_ms,
            error_message=msg.error_message,
        )


@dataclass(frozen=True, slots=True)
class RunEvent:
    seq: int
    stdout: bytes | None = None
    stderr: bytes | None = None
    exit: CommandExit | None = None

    @classmethod
    def from_proto(cls, msg: pb.RunCommandEvent) -> RunEvent:
        which = msg.WhichOneof("event")
        if which == "stdout":
            return cls(seq=msg.seq, stdout=bytes(msg.stdout))
        if which == "stderr":
            return cls(seq=msg.seq, stderr=bytes(msg.stderr))
        if which == "exit":
            return cls(seq=msg.seq, exit=CommandExit.from_proto(msg.exit))
        return cls(seq=msg.seq)


@dataclass(frozen=True, slots=True)
class RunResult:
    stdout_bytes: bytes
    stderr_bytes: bytes
    exit_code: int
    signal: int
    status: CommandExitStatus
    duration_ms: int
    error_message: str = ""

    @property
    def stdout(self) -> str:
        return self.stdout_bytes.decode("utf-8", errors="replace")

    @property
    def stderr(self) -> str:
        return self.stderr_bytes.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return self.status == CommandExitStatus.EXITED and self.exit_code == 0


@dataclass(frozen=True, slots=True)
class RollbackResult:
    sandbox: SandboxInfo
    epoch_id: int
    dirty_pages_discarded: int
    rollback_us: int

    @classmethod
    def from_proto(cls, msg: pb.RollbackSandboxResponse) -> RollbackResult:
        return cls(
            sandbox=SandboxInfo.from_proto(msg.sandbox),
            epoch_id=msg.epoch_id,
            dirty_pages_discarded=msg.dirty_pages_discarded,
            rollback_us=msg.rollback_us,
        )


@dataclass(frozen=True, slots=True)
class CopyResult:
    bytes_transferred: int
    files_transferred: int

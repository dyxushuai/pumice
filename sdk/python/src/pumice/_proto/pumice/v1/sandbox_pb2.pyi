from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class SandboxState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    SANDBOX_STATE_UNSPECIFIED: _ClassVar[SandboxState]
    SANDBOX_STATE_STARTING: _ClassVar[SandboxState]
    SANDBOX_STATE_READY: _ClassVar[SandboxState]
    SANDBOX_STATE_RUNNING: _ClassVar[SandboxState]
    SANDBOX_STATE_CHECKPOINTING: _ClassVar[SandboxState]
    SANDBOX_STATE_ROLLING_BACK: _ClassVar[SandboxState]
    SANDBOX_STATE_STOPPING: _ClassVar[SandboxState]
    SANDBOX_STATE_STOPPED: _ClassVar[SandboxState]
    SANDBOX_STATE_FAILED: _ClassVar[SandboxState]

class CopyFormat(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COPY_FORMAT_UNSPECIFIED: _ClassVar[CopyFormat]
    COPY_FORMAT_SINGLE_FILE: _ClassVar[CopyFormat]
    COPY_FORMAT_TAR: _ClassVar[CopyFormat]
    COPY_FORMAT_TAR_GZ: _ClassVar[CopyFormat]

class CommandExitStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    COMMAND_EXIT_STATUS_UNSPECIFIED: _ClassVar[CommandExitStatus]
    COMMAND_EXIT_STATUS_EXITED: _ClassVar[CommandExitStatus]
    COMMAND_EXIT_STATUS_SIGNALED: _ClassVar[CommandExitStatus]
    COMMAND_EXIT_STATUS_CANCELLED: _ClassVar[CommandExitStatus]
    COMMAND_EXIT_STATUS_TIMED_OUT: _ClassVar[CommandExitStatus]
    COMMAND_EXIT_STATUS_SPAWN_ERROR: _ClassVar[CommandExitStatus]
SANDBOX_STATE_UNSPECIFIED: SandboxState
SANDBOX_STATE_STARTING: SandboxState
SANDBOX_STATE_READY: SandboxState
SANDBOX_STATE_RUNNING: SandboxState
SANDBOX_STATE_CHECKPOINTING: SandboxState
SANDBOX_STATE_ROLLING_BACK: SandboxState
SANDBOX_STATE_STOPPING: SandboxState
SANDBOX_STATE_STOPPED: SandboxState
SANDBOX_STATE_FAILED: SandboxState
COPY_FORMAT_UNSPECIFIED: CopyFormat
COPY_FORMAT_SINGLE_FILE: CopyFormat
COPY_FORMAT_TAR: CopyFormat
COPY_FORMAT_TAR_GZ: CopyFormat
COMMAND_EXIT_STATUS_UNSPECIFIED: CommandExitStatus
COMMAND_EXIT_STATUS_EXITED: CommandExitStatus
COMMAND_EXIT_STATUS_SIGNALED: CommandExitStatus
COMMAND_EXIT_STATUS_CANCELLED: CommandExitStatus
COMMAND_EXIT_STATUS_TIMED_OUT: CommandExitStatus
COMMAND_EXIT_STATUS_SPAWN_ERROR: CommandExitStatus

class NetworkConfig(_message.Message):
    __slots__ = ("enabled", "allowed_hosts")
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_HOSTS_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    allowed_hosts: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, enabled: _Optional[bool] = ..., allowed_hosts: _Optional[_Iterable[str]] = ...) -> None: ...

class WorkspaceConfig(_message.Message):
    __slots__ = ("host_repo_path", "mount_path", "read_only_anchor")
    HOST_REPO_PATH_FIELD_NUMBER: _ClassVar[int]
    MOUNT_PATH_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_ANCHOR_FIELD_NUMBER: _ClassVar[int]
    host_repo_path: str
    mount_path: str
    read_only_anchor: bool
    def __init__(self, host_repo_path: _Optional[str] = ..., mount_path: _Optional[str] = ..., read_only_anchor: _Optional[bool] = ...) -> None: ...

class PtyConfig(_message.Message):
    __slots__ = ("enabled", "rows", "cols", "term")
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    ROWS_FIELD_NUMBER: _ClassVar[int]
    COLS_FIELD_NUMBER: _ClassVar[int]
    TERM_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    rows: int
    cols: int
    term: str
    def __init__(self, enabled: _Optional[bool] = ..., rows: _Optional[int] = ..., cols: _Optional[int] = ..., term: _Optional[str] = ...) -> None: ...

class SandboxInfo(_message.Message):
    __slots__ = ("id", "name", "state", "parent_checkpoint_id", "epoch_id", "vcpu_count", "mem_size_mib", "created_at_unix_ms", "labels", "vmm_pid", "exit_reason", "serial_log_tail", "rollback_count", "last_rollback_us")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    PARENT_CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    EPOCH_ID_FIELD_NUMBER: _ClassVar[int]
    VCPU_COUNT_FIELD_NUMBER: _ClassVar[int]
    MEM_SIZE_MIB_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    VMM_PID_FIELD_NUMBER: _ClassVar[int]
    EXIT_REASON_FIELD_NUMBER: _ClassVar[int]
    SERIAL_LOG_TAIL_FIELD_NUMBER: _ClassVar[int]
    ROLLBACK_COUNT_FIELD_NUMBER: _ClassVar[int]
    LAST_ROLLBACK_US_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    state: SandboxState
    parent_checkpoint_id: str
    epoch_id: int
    vcpu_count: int
    mem_size_mib: int
    created_at_unix_ms: int
    labels: _containers.ScalarMap[str, str]
    vmm_pid: int
    exit_reason: str
    serial_log_tail: str
    rollback_count: int
    last_rollback_us: int
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., state: _Optional[_Union[SandboxState, str]] = ..., parent_checkpoint_id: _Optional[str] = ..., epoch_id: _Optional[int] = ..., vcpu_count: _Optional[int] = ..., mem_size_mib: _Optional[int] = ..., created_at_unix_ms: _Optional[int] = ..., labels: _Optional[_Mapping[str, str]] = ..., vmm_pid: _Optional[int] = ..., exit_reason: _Optional[str] = ..., serial_log_tail: _Optional[str] = ..., rollback_count: _Optional[int] = ..., last_rollback_us: _Optional[int] = ...) -> None: ...

class CheckpointInfo(_message.Message):
    __slots__ = ("id", "name", "source_sandbox_id", "vcpu_count", "mem_size_mib", "memory_file_bytes", "created_at_unix_ms", "ref_count", "labels", "asset_version", "parent_checkpoint_id", "depth", "child_count", "descendant_ref_count")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    VCPU_COUNT_FIELD_NUMBER: _ClassVar[int]
    MEM_SIZE_MIB_FIELD_NUMBER: _ClassVar[int]
    MEMORY_FILE_BYTES_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    REF_COUNT_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    ASSET_VERSION_FIELD_NUMBER: _ClassVar[int]
    PARENT_CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    DEPTH_FIELD_NUMBER: _ClassVar[int]
    CHILD_COUNT_FIELD_NUMBER: _ClassVar[int]
    DESCENDANT_REF_COUNT_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    source_sandbox_id: str
    vcpu_count: int
    mem_size_mib: int
    memory_file_bytes: int
    created_at_unix_ms: int
    ref_count: int
    labels: _containers.ScalarMap[str, str]
    asset_version: str
    parent_checkpoint_id: str
    depth: int
    child_count: int
    descendant_ref_count: int
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., source_sandbox_id: _Optional[str] = ..., vcpu_count: _Optional[int] = ..., mem_size_mib: _Optional[int] = ..., memory_file_bytes: _Optional[int] = ..., created_at_unix_ms: _Optional[int] = ..., ref_count: _Optional[int] = ..., labels: _Optional[_Mapping[str, str]] = ..., asset_version: _Optional[str] = ..., parent_checkpoint_id: _Optional[str] = ..., depth: _Optional[int] = ..., child_count: _Optional[int] = ..., descendant_ref_count: _Optional[int] = ...) -> None: ...

class GetCapabilitiesRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class CapabilityFlags(_message.Message):
    __slots__ = ("warm_base_fork", "in_place_rollback", "virtio_console_shm", "pure_ram_overlay", "file_copy", "mcp_server", "user_space_network", "interactive_pty", "workspace_cow")
    WARM_BASE_FORK_FIELD_NUMBER: _ClassVar[int]
    IN_PLACE_ROLLBACK_FIELD_NUMBER: _ClassVar[int]
    VIRTIO_CONSOLE_SHM_FIELD_NUMBER: _ClassVar[int]
    PURE_RAM_OVERLAY_FIELD_NUMBER: _ClassVar[int]
    FILE_COPY_FIELD_NUMBER: _ClassVar[int]
    MCP_SERVER_FIELD_NUMBER: _ClassVar[int]
    USER_SPACE_NETWORK_FIELD_NUMBER: _ClassVar[int]
    INTERACTIVE_PTY_FIELD_NUMBER: _ClassVar[int]
    WORKSPACE_COW_FIELD_NUMBER: _ClassVar[int]
    warm_base_fork: bool
    in_place_rollback: bool
    virtio_console_shm: bool
    pure_ram_overlay: bool
    file_copy: bool
    mcp_server: bool
    user_space_network: bool
    interactive_pty: bool
    workspace_cow: bool
    def __init__(self, warm_base_fork: _Optional[bool] = ..., in_place_rollback: _Optional[bool] = ..., virtio_console_shm: _Optional[bool] = ..., pure_ram_overlay: _Optional[bool] = ..., file_copy: _Optional[bool] = ..., mcp_server: _Optional[bool] = ..., user_space_network: _Optional[bool] = ..., interactive_pty: _Optional[bool] = ..., workspace_cow: _Optional[bool] = ...) -> None: ...

class GetCapabilitiesResponse(_message.Message):
    __slots__ = ("daemon_version", "wire_protocol_version", "api_version", "host_arch", "kvm_available", "asset_version", "assets_ready", "default_vcpu_count", "default_mem_size_mib", "default_command_timeout_ms", "capabilities")
    DAEMON_VERSION_FIELD_NUMBER: _ClassVar[int]
    WIRE_PROTOCOL_VERSION_FIELD_NUMBER: _ClassVar[int]
    API_VERSION_FIELD_NUMBER: _ClassVar[int]
    HOST_ARCH_FIELD_NUMBER: _ClassVar[int]
    KVM_AVAILABLE_FIELD_NUMBER: _ClassVar[int]
    ASSET_VERSION_FIELD_NUMBER: _ClassVar[int]
    ASSETS_READY_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_VCPU_COUNT_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_MEM_SIZE_MIB_FIELD_NUMBER: _ClassVar[int]
    DEFAULT_COMMAND_TIMEOUT_MS_FIELD_NUMBER: _ClassVar[int]
    CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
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
    def __init__(self, daemon_version: _Optional[str] = ..., wire_protocol_version: _Optional[int] = ..., api_version: _Optional[str] = ..., host_arch: _Optional[str] = ..., kvm_available: _Optional[bool] = ..., asset_version: _Optional[str] = ..., assets_ready: _Optional[bool] = ..., default_vcpu_count: _Optional[int] = ..., default_mem_size_mib: _Optional[int] = ..., default_command_timeout_ms: _Optional[int] = ..., capabilities: _Optional[_Union[CapabilityFlags, _Mapping]] = ...) -> None: ...

class CreateSandboxRequest(_message.Message):
    __slots__ = ("name", "vcpu_count", "mem_size_mib", "env", "labels", "assets_dir", "boot_timeout_ms", "network", "workspace")
    class EnvEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    NAME_FIELD_NUMBER: _ClassVar[int]
    VCPU_COUNT_FIELD_NUMBER: _ClassVar[int]
    MEM_SIZE_MIB_FIELD_NUMBER: _ClassVar[int]
    ENV_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    ASSETS_DIR_FIELD_NUMBER: _ClassVar[int]
    BOOT_TIMEOUT_MS_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    WORKSPACE_FIELD_NUMBER: _ClassVar[int]
    name: str
    vcpu_count: int
    mem_size_mib: int
    env: _containers.ScalarMap[str, str]
    labels: _containers.ScalarMap[str, str]
    assets_dir: str
    boot_timeout_ms: int
    network: NetworkConfig
    workspace: WorkspaceConfig
    def __init__(self, name: _Optional[str] = ..., vcpu_count: _Optional[int] = ..., mem_size_mib: _Optional[int] = ..., env: _Optional[_Mapping[str, str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., assets_dir: _Optional[str] = ..., boot_timeout_ms: _Optional[int] = ..., network: _Optional[_Union[NetworkConfig, _Mapping]] = ..., workspace: _Optional[_Union[WorkspaceConfig, _Mapping]] = ...) -> None: ...

class CreateSandboxResponse(_message.Message):
    __slots__ = ("sandbox", "boot_us")
    SANDBOX_FIELD_NUMBER: _ClassVar[int]
    BOOT_US_FIELD_NUMBER: _ClassVar[int]
    sandbox: SandboxInfo
    boot_us: int
    def __init__(self, sandbox: _Optional[_Union[SandboxInfo, _Mapping]] = ..., boot_us: _Optional[int] = ...) -> None: ...

class GetSandboxRequest(_message.Message):
    __slots__ = ("sandbox_id",)
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    def __init__(self, sandbox_id: _Optional[str] = ...) -> None: ...

class GetSandboxResponse(_message.Message):
    __slots__ = ("sandbox",)
    SANDBOX_FIELD_NUMBER: _ClassVar[int]
    sandbox: SandboxInfo
    def __init__(self, sandbox: _Optional[_Union[SandboxInfo, _Mapping]] = ...) -> None: ...

class ListSandboxesRequest(_message.Message):
    __slots__ = ("states", "label_selector", "parent_checkpoint_id")
    class LabelSelectorEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    STATES_FIELD_NUMBER: _ClassVar[int]
    LABEL_SELECTOR_FIELD_NUMBER: _ClassVar[int]
    PARENT_CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    states: _containers.RepeatedScalarFieldContainer[SandboxState]
    label_selector: _containers.ScalarMap[str, str]
    parent_checkpoint_id: str
    def __init__(self, states: _Optional[_Iterable[_Union[SandboxState, str]]] = ..., label_selector: _Optional[_Mapping[str, str]] = ..., parent_checkpoint_id: _Optional[str] = ...) -> None: ...

class ListSandboxesResponse(_message.Message):
    __slots__ = ("sandboxes",)
    SANDBOXES_FIELD_NUMBER: _ClassVar[int]
    sandboxes: _containers.RepeatedCompositeFieldContainer[SandboxInfo]
    def __init__(self, sandboxes: _Optional[_Iterable[_Union[SandboxInfo, _Mapping]]] = ...) -> None: ...

class RemoveSandboxRequest(_message.Message):
    __slots__ = ("sandbox_id", "force")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    force: bool
    def __init__(self, sandbox_id: _Optional[str] = ..., force: _Optional[bool] = ...) -> None: ...

class RemoveSandboxResponse(_message.Message):
    __slots__ = ("sandbox_id",)
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    def __init__(self, sandbox_id: _Optional[str] = ...) -> None: ...

class RunCommandRequest(_message.Message):
    __slots__ = ("sandbox_id", "argv", "env", "cwd", "timeout_ms", "pty")
    class EnvEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    ARGV_FIELD_NUMBER: _ClassVar[int]
    ENV_FIELD_NUMBER: _ClassVar[int]
    CWD_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_MS_FIELD_NUMBER: _ClassVar[int]
    PTY_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    argv: _containers.RepeatedScalarFieldContainer[str]
    env: _containers.ScalarMap[str, str]
    cwd: str
    timeout_ms: int
    pty: PtyConfig
    def __init__(self, sandbox_id: _Optional[str] = ..., argv: _Optional[_Iterable[str]] = ..., env: _Optional[_Mapping[str, str]] = ..., cwd: _Optional[str] = ..., timeout_ms: _Optional[int] = ..., pty: _Optional[_Union[PtyConfig, _Mapping]] = ...) -> None: ...

class CommandExit(_message.Message):
    __slots__ = ("exit_code", "signal", "status", "duration_ms", "error_message")
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    ERROR_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    exit_code: int
    signal: int
    status: CommandExitStatus
    duration_ms: int
    error_message: str
    def __init__(self, exit_code: _Optional[int] = ..., signal: _Optional[int] = ..., status: _Optional[_Union[CommandExitStatus, str]] = ..., duration_ms: _Optional[int] = ..., error_message: _Optional[str] = ...) -> None: ...

class RunCommandEvent(_message.Message):
    __slots__ = ("stdout", "stderr", "exit", "seq")
    STDOUT_FIELD_NUMBER: _ClassVar[int]
    STDERR_FIELD_NUMBER: _ClassVar[int]
    EXIT_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    stdout: bytes
    stderr: bytes
    exit: CommandExit
    seq: int
    def __init__(self, stdout: _Optional[bytes] = ..., stderr: _Optional[bytes] = ..., exit: _Optional[_Union[CommandExit, _Mapping]] = ..., seq: _Optional[int] = ...) -> None: ...

class CopyToSandboxHeader(_message.Message):
    __slots__ = ("sandbox_id", "guest_path", "format", "mode", "total_bytes")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    FORMAT_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    guest_path: str
    format: CopyFormat
    mode: int
    total_bytes: int
    def __init__(self, sandbox_id: _Optional[str] = ..., guest_path: _Optional[str] = ..., format: _Optional[_Union[CopyFormat, str]] = ..., mode: _Optional[int] = ..., total_bytes: _Optional[int] = ...) -> None: ...

class CopyToSandboxRequest(_message.Message):
    __slots__ = ("header", "chunk")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    header: CopyToSandboxHeader
    chunk: bytes
    def __init__(self, header: _Optional[_Union[CopyToSandboxHeader, _Mapping]] = ..., chunk: _Optional[bytes] = ...) -> None: ...

class CopyToSandboxResponse(_message.Message):
    __slots__ = ("bytes_transferred", "files_transferred")
    BYTES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    FILES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    bytes_transferred: int
    files_transferred: int
    def __init__(self, bytes_transferred: _Optional[int] = ..., files_transferred: _Optional[int] = ...) -> None: ...

class CopyFromSandboxRequest(_message.Message):
    __slots__ = ("sandbox_id", "guest_path", "format", "max_bytes", "max_files")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    FORMAT_FIELD_NUMBER: _ClassVar[int]
    MAX_BYTES_FIELD_NUMBER: _ClassVar[int]
    MAX_FILES_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    guest_path: str
    format: CopyFormat
    max_bytes: int
    max_files: int
    def __init__(self, sandbox_id: _Optional[str] = ..., guest_path: _Optional[str] = ..., format: _Optional[_Union[CopyFormat, str]] = ..., max_bytes: _Optional[int] = ..., max_files: _Optional[int] = ...) -> None: ...

class CopyFromSandboxHeader(_message.Message):
    __slots__ = ("format", "total_bytes", "mode")
    FORMAT_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    format: CopyFormat
    total_bytes: int
    mode: int
    def __init__(self, format: _Optional[_Union[CopyFormat, str]] = ..., total_bytes: _Optional[int] = ..., mode: _Optional[int] = ...) -> None: ...

class CopyFromSandboxTrailer(_message.Message):
    __slots__ = ("bytes_transferred", "files_transferred")
    BYTES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    FILES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    bytes_transferred: int
    files_transferred: int
    def __init__(self, bytes_transferred: _Optional[int] = ..., files_transferred: _Optional[int] = ...) -> None: ...

class CopyFromSandboxResponse(_message.Message):
    __slots__ = ("header", "chunk", "trailer")
    HEADER_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    TRAILER_FIELD_NUMBER: _ClassVar[int]
    header: CopyFromSandboxHeader
    chunk: bytes
    trailer: CopyFromSandboxTrailer
    def __init__(self, header: _Optional[_Union[CopyFromSandboxHeader, _Mapping]] = ..., chunk: _Optional[bytes] = ..., trailer: _Optional[_Union[CopyFromSandboxTrailer, _Mapping]] = ...) -> None: ...

class CreateCheckpointRequest(_message.Message):
    __slots__ = ("sandbox_id", "name", "labels")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    name: str
    labels: _containers.ScalarMap[str, str]
    def __init__(self, sandbox_id: _Optional[str] = ..., name: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class CreateCheckpointResponse(_message.Message):
    __slots__ = ("checkpoint", "checkpoint_us")
    CHECKPOINT_FIELD_NUMBER: _ClassVar[int]
    CHECKPOINT_US_FIELD_NUMBER: _ClassVar[int]
    checkpoint: CheckpointInfo
    checkpoint_us: int
    def __init__(self, checkpoint: _Optional[_Union[CheckpointInfo, _Mapping]] = ..., checkpoint_us: _Optional[int] = ...) -> None: ...

class ListCheckpointsRequest(_message.Message):
    __slots__ = ("label_selector", "parent_checkpoint_id", "ancestor_checkpoint_id")
    class LabelSelectorEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    LABEL_SELECTOR_FIELD_NUMBER: _ClassVar[int]
    PARENT_CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    ANCESTOR_CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    label_selector: _containers.ScalarMap[str, str]
    parent_checkpoint_id: str
    ancestor_checkpoint_id: str
    def __init__(self, label_selector: _Optional[_Mapping[str, str]] = ..., parent_checkpoint_id: _Optional[str] = ..., ancestor_checkpoint_id: _Optional[str] = ...) -> None: ...

class ListCheckpointsResponse(_message.Message):
    __slots__ = ("checkpoints",)
    CHECKPOINTS_FIELD_NUMBER: _ClassVar[int]
    checkpoints: _containers.RepeatedCompositeFieldContainer[CheckpointInfo]
    def __init__(self, checkpoints: _Optional[_Iterable[_Union[CheckpointInfo, _Mapping]]] = ...) -> None: ...

class RemoveCheckpointRequest(_message.Message):
    __slots__ = ("checkpoint_id", "force", "recursive")
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    FORCE_FIELD_NUMBER: _ClassVar[int]
    RECURSIVE_FIELD_NUMBER: _ClassVar[int]
    checkpoint_id: str
    force: bool
    recursive: bool
    def __init__(self, checkpoint_id: _Optional[str] = ..., force: _Optional[bool] = ..., recursive: _Optional[bool] = ...) -> None: ...

class RemoveCheckpointResponse(_message.Message):
    __slots__ = ("checkpoint_id", "removed_checkpoint_ids")
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    REMOVED_CHECKPOINT_IDS_FIELD_NUMBER: _ClassVar[int]
    checkpoint_id: str
    removed_checkpoint_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, checkpoint_id: _Optional[str] = ..., removed_checkpoint_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class ForkSandboxRequest(_message.Message):
    __slots__ = ("checkpoint_id", "name", "labels", "prewarm_hot_pages", "network", "workspace")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    CHECKPOINT_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    PREWARM_HOT_PAGES_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    WORKSPACE_FIELD_NUMBER: _ClassVar[int]
    checkpoint_id: str
    name: str
    labels: _containers.ScalarMap[str, str]
    prewarm_hot_pages: bool
    network: NetworkConfig
    workspace: WorkspaceConfig
    def __init__(self, checkpoint_id: _Optional[str] = ..., name: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., prewarm_hot_pages: _Optional[bool] = ..., network: _Optional[_Union[NetworkConfig, _Mapping]] = ..., workspace: _Optional[_Union[WorkspaceConfig, _Mapping]] = ...) -> None: ...

class ForkSandboxResponse(_message.Message):
    __slots__ = ("sandbox", "fork_us")
    SANDBOX_FIELD_NUMBER: _ClassVar[int]
    FORK_US_FIELD_NUMBER: _ClassVar[int]
    sandbox: SandboxInfo
    fork_us: int
    def __init__(self, sandbox: _Optional[_Union[SandboxInfo, _Mapping]] = ..., fork_us: _Optional[int] = ...) -> None: ...

class RollbackSandboxRequest(_message.Message):
    __slots__ = ("sandbox_id",)
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    def __init__(self, sandbox_id: _Optional[str] = ...) -> None: ...

class RollbackSandboxResponse(_message.Message):
    __slots__ = ("sandbox", "epoch_id", "dirty_pages_discarded", "rollback_us")
    SANDBOX_FIELD_NUMBER: _ClassVar[int]
    EPOCH_ID_FIELD_NUMBER: _ClassVar[int]
    DIRTY_PAGES_DISCARDED_FIELD_NUMBER: _ClassVar[int]
    ROLLBACK_US_FIELD_NUMBER: _ClassVar[int]
    sandbox: SandboxInfo
    epoch_id: int
    dirty_pages_discarded: int
    rollback_us: int
    def __init__(self, sandbox: _Optional[_Union[SandboxInfo, _Mapping]] = ..., epoch_id: _Optional[int] = ..., dirty_pages_discarded: _Optional[int] = ..., rollback_us: _Optional[int] = ...) -> None: ...

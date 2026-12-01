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

class ProxyUpstreamTlsMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PROXY_UPSTREAM_TLS_MODE_UNSPECIFIED: _ClassVar[ProxyUpstreamTlsMode]
    PROXY_UPSTREAM_TLS_MODE_ALL_ALLOWLISTED: _ClassVar[ProxyUpstreamTlsMode]
    PROXY_UPSTREAM_TLS_MODE_MATCHED_HOSTS: _ClassVar[ProxyUpstreamTlsMode]

class WorkspaceDiffKind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    WORKSPACE_DIFF_KIND_UNSPECIFIED: _ClassVar[WorkspaceDiffKind]
    WORKSPACE_DIFF_KIND_ADDED: _ClassVar[WorkspaceDiffKind]
    WORKSPACE_DIFF_KIND_DELETED: _ClassVar[WorkspaceDiffKind]
    WORKSPACE_DIFF_KIND_MODIFIED: _ClassVar[WorkspaceDiffKind]

class WorkspaceDriftPolicy(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    WORKSPACE_DRIFT_POLICY_UNSPECIFIED: _ClassVar[WorkspaceDriftPolicy]
    WORKSPACE_DRIFT_POLICY_FAIL_ON_CONFLICT: _ClassVar[WorkspaceDriftPolicy]
    WORKSPACE_DRIFT_POLICY_FAIL_ON_ANY_DRIFT: _ClassVar[WorkspaceDriftPolicy]
    WORKSPACE_DRIFT_POLICY_FORCE_OVERWRITE: _ClassVar[WorkspaceDriftPolicy]

class WorkspaceGitMergeMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    WORKSPACE_GIT_MERGE_MODE_UNSPECIFIED: _ClassVar[WorkspaceGitMergeMode]
    WORKSPACE_GIT_MERGE_MODE_NONE: _ClassVar[WorkspaceGitMergeMode]
    WORKSPACE_GIT_MERGE_MODE_WORKING_TREE: _ClassVar[WorkspaceGitMergeMode]
    WORKSPACE_GIT_MERGE_MODE_NEW_BRANCH: _ClassVar[WorkspaceGitMergeMode]

class DiskCloneMethod(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    DISK_CLONE_METHOD_UNSPECIFIED: _ClassVar[DiskCloneMethod]
    DISK_CLONE_METHOD_REFLINK: _ClassVar[DiskCloneMethod]
    DISK_CLONE_METHOD_SPARSE_COPY: _ClassVar[DiskCloneMethod]

class PtySessionState(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    PTY_SESSION_STATE_UNSPECIFIED: _ClassVar[PtySessionState]
    PTY_SESSION_STATE_ATTACHED: _ClassVar[PtySessionState]
    PTY_SESSION_STATE_DETACHED: _ClassVar[PtySessionState]
    PTY_SESSION_STATE_EXITED: _ClassVar[PtySessionState]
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
PROXY_UPSTREAM_TLS_MODE_UNSPECIFIED: ProxyUpstreamTlsMode
PROXY_UPSTREAM_TLS_MODE_ALL_ALLOWLISTED: ProxyUpstreamTlsMode
PROXY_UPSTREAM_TLS_MODE_MATCHED_HOSTS: ProxyUpstreamTlsMode
WORKSPACE_DIFF_KIND_UNSPECIFIED: WorkspaceDiffKind
WORKSPACE_DIFF_KIND_ADDED: WorkspaceDiffKind
WORKSPACE_DIFF_KIND_DELETED: WorkspaceDiffKind
WORKSPACE_DIFF_KIND_MODIFIED: WorkspaceDiffKind
WORKSPACE_DRIFT_POLICY_UNSPECIFIED: WorkspaceDriftPolicy
WORKSPACE_DRIFT_POLICY_FAIL_ON_CONFLICT: WorkspaceDriftPolicy
WORKSPACE_DRIFT_POLICY_FAIL_ON_ANY_DRIFT: WorkspaceDriftPolicy
WORKSPACE_DRIFT_POLICY_FORCE_OVERWRITE: WorkspaceDriftPolicy
WORKSPACE_GIT_MERGE_MODE_UNSPECIFIED: WorkspaceGitMergeMode
WORKSPACE_GIT_MERGE_MODE_NONE: WorkspaceGitMergeMode
WORKSPACE_GIT_MERGE_MODE_WORKING_TREE: WorkspaceGitMergeMode
WORKSPACE_GIT_MERGE_MODE_NEW_BRANCH: WorkspaceGitMergeMode
DISK_CLONE_METHOD_UNSPECIFIED: DiskCloneMethod
DISK_CLONE_METHOD_REFLINK: DiskCloneMethod
DISK_CLONE_METHOD_SPARSE_COPY: DiskCloneMethod
PTY_SESSION_STATE_UNSPECIFIED: PtySessionState
PTY_SESSION_STATE_ATTACHED: PtySessionState
PTY_SESSION_STATE_DETACHED: PtySessionState
PTY_SESSION_STATE_EXITED: PtySessionState

class SecretPlaceholderConfig(_message.Message):
    __slots__ = ("name", "allowed_hosts", "host_env_var", "host_file_path", "placeholder", "inject_query", "inject_body")
    NAME_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_HOSTS_FIELD_NUMBER: _ClassVar[int]
    HOST_ENV_VAR_FIELD_NUMBER: _ClassVar[int]
    HOST_FILE_PATH_FIELD_NUMBER: _ClassVar[int]
    PLACEHOLDER_FIELD_NUMBER: _ClassVar[int]
    INJECT_QUERY_FIELD_NUMBER: _ClassVar[int]
    INJECT_BODY_FIELD_NUMBER: _ClassVar[int]
    name: str
    allowed_hosts: _containers.RepeatedScalarFieldContainer[str]
    host_env_var: str
    host_file_path: str
    placeholder: str
    inject_query: bool
    inject_body: bool
    def __init__(self, name: _Optional[str] = ..., allowed_hosts: _Optional[_Iterable[str]] = ..., host_env_var: _Optional[str] = ..., host_file_path: _Optional[str] = ..., placeholder: _Optional[str] = ..., inject_query: _Optional[bool] = ..., inject_body: _Optional[bool] = ...) -> None: ...

class NetworkConfig(_message.Message):
    __slots__ = ("enabled", "allowed_hosts", "secrets", "deny_connect", "upstream_tls_mode", "upstream_tls_hosts", "enable_mitm", "mitm_hosts", "mitm_ca_guest_path")
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_HOSTS_FIELD_NUMBER: _ClassVar[int]
    SECRETS_FIELD_NUMBER: _ClassVar[int]
    DENY_CONNECT_FIELD_NUMBER: _ClassVar[int]
    UPSTREAM_TLS_MODE_FIELD_NUMBER: _ClassVar[int]
    UPSTREAM_TLS_HOSTS_FIELD_NUMBER: _ClassVar[int]
    ENABLE_MITM_FIELD_NUMBER: _ClassVar[int]
    MITM_HOSTS_FIELD_NUMBER: _ClassVar[int]
    MITM_CA_GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    allowed_hosts: _containers.RepeatedScalarFieldContainer[str]
    secrets: _containers.RepeatedCompositeFieldContainer[SecretPlaceholderConfig]
    deny_connect: bool
    upstream_tls_mode: ProxyUpstreamTlsMode
    upstream_tls_hosts: _containers.RepeatedScalarFieldContainer[str]
    enable_mitm: bool
    mitm_hosts: _containers.RepeatedScalarFieldContainer[str]
    mitm_ca_guest_path: str
    def __init__(self, enabled: _Optional[bool] = ..., allowed_hosts: _Optional[_Iterable[str]] = ..., secrets: _Optional[_Iterable[_Union[SecretPlaceholderConfig, _Mapping]]] = ..., deny_connect: _Optional[bool] = ..., upstream_tls_mode: _Optional[_Union[ProxyUpstreamTlsMode, str]] = ..., upstream_tls_hosts: _Optional[_Iterable[str]] = ..., enable_mitm: _Optional[bool] = ..., mitm_hosts: _Optional[_Iterable[str]] = ..., mitm_ca_guest_path: _Optional[str] = ...) -> None: ...

class WorkspaceConfig(_message.Message):
    __slots__ = ("host_repo_path", "mount_path", "read_only_anchor", "branch", "git_repo")
    HOST_REPO_PATH_FIELD_NUMBER: _ClassVar[int]
    MOUNT_PATH_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_ANCHOR_FIELD_NUMBER: _ClassVar[int]
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    GIT_REPO_FIELD_NUMBER: _ClassVar[int]
    host_repo_path: str
    mount_path: str
    read_only_anchor: bool
    branch: str
    git_repo: bool
    def __init__(self, host_repo_path: _Optional[str] = ..., mount_path: _Optional[str] = ..., read_only_anchor: _Optional[bool] = ..., branch: _Optional[str] = ..., git_repo: _Optional[bool] = ...) -> None: ...

class PersistentDiskConfig(_message.Message):
    __slots__ = ("disk_id", "mount_path", "read_only", "cache_key")
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    MOUNT_PATH_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    CACHE_KEY_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    mount_path: str
    read_only: bool
    cache_key: str
    def __init__(self, disk_id: _Optional[str] = ..., mount_path: _Optional[str] = ..., read_only: _Optional[bool] = ..., cache_key: _Optional[str] = ...) -> None: ...

class SandboxNetworkInfo(_message.Message):
    __slots__ = ("enabled", "proxy_url", "allowed_hosts", "secret_names", "secret_placeholders", "deny_connect", "upstream_tls_mode", "mitm_enabled", "mitm_ca_cert_pem", "mitm_ca_guest_path", "mitm_hosts")
    class SecretPlaceholdersEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    PROXY_URL_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_HOSTS_FIELD_NUMBER: _ClassVar[int]
    SECRET_NAMES_FIELD_NUMBER: _ClassVar[int]
    SECRET_PLACEHOLDERS_FIELD_NUMBER: _ClassVar[int]
    DENY_CONNECT_FIELD_NUMBER: _ClassVar[int]
    UPSTREAM_TLS_MODE_FIELD_NUMBER: _ClassVar[int]
    MITM_ENABLED_FIELD_NUMBER: _ClassVar[int]
    MITM_CA_CERT_PEM_FIELD_NUMBER: _ClassVar[int]
    MITM_CA_GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    MITM_HOSTS_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    proxy_url: str
    allowed_hosts: _containers.RepeatedScalarFieldContainer[str]
    secret_names: _containers.RepeatedScalarFieldContainer[str]
    secret_placeholders: _containers.ScalarMap[str, str]
    deny_connect: bool
    upstream_tls_mode: ProxyUpstreamTlsMode
    mitm_enabled: bool
    mitm_ca_cert_pem: str
    mitm_ca_guest_path: str
    mitm_hosts: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, enabled: _Optional[bool] = ..., proxy_url: _Optional[str] = ..., allowed_hosts: _Optional[_Iterable[str]] = ..., secret_names: _Optional[_Iterable[str]] = ..., secret_placeholders: _Optional[_Mapping[str, str]] = ..., deny_connect: _Optional[bool] = ..., upstream_tls_mode: _Optional[_Union[ProxyUpstreamTlsMode, str]] = ..., mitm_enabled: _Optional[bool] = ..., mitm_ca_cert_pem: _Optional[str] = ..., mitm_ca_guest_path: _Optional[str] = ..., mitm_hosts: _Optional[_Iterable[str]] = ...) -> None: ...

class SandboxWorkspaceInfo(_message.Message):
    __slots__ = ("branch", "mount_path", "base_commit", "head_commit", "tree_id", "host_repo_path")
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    MOUNT_PATH_FIELD_NUMBER: _ClassVar[int]
    BASE_COMMIT_FIELD_NUMBER: _ClassVar[int]
    HEAD_COMMIT_FIELD_NUMBER: _ClassVar[int]
    TREE_ID_FIELD_NUMBER: _ClassVar[int]
    HOST_REPO_PATH_FIELD_NUMBER: _ClassVar[int]
    branch: str
    mount_path: str
    base_commit: str
    head_commit: str
    tree_id: str
    host_repo_path: str
    def __init__(self, branch: _Optional[str] = ..., mount_path: _Optional[str] = ..., base_commit: _Optional[str] = ..., head_commit: _Optional[str] = ..., tree_id: _Optional[str] = ..., host_repo_path: _Optional[str] = ...) -> None: ...

class SandboxDiskInfo(_message.Message):
    __slots__ = ("disk_id", "mount_path", "read_only", "device_path", "cache_key", "ephemeral")
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    MOUNT_PATH_FIELD_NUMBER: _ClassVar[int]
    READ_ONLY_FIELD_NUMBER: _ClassVar[int]
    DEVICE_PATH_FIELD_NUMBER: _ClassVar[int]
    CACHE_KEY_FIELD_NUMBER: _ClassVar[int]
    EPHEMERAL_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    mount_path: str
    read_only: bool
    device_path: str
    cache_key: str
    ephemeral: bool
    def __init__(self, disk_id: _Optional[str] = ..., mount_path: _Optional[str] = ..., read_only: _Optional[bool] = ..., device_path: _Optional[str] = ..., cache_key: _Optional[str] = ..., ephemeral: _Optional[bool] = ...) -> None: ...

class PtyConfig(_message.Message):
    __slots__ = ("enabled", "rows", "cols", "term", "session_id", "detach_on_disconnect", "replay_bytes")
    ENABLED_FIELD_NUMBER: _ClassVar[int]
    ROWS_FIELD_NUMBER: _ClassVar[int]
    COLS_FIELD_NUMBER: _ClassVar[int]
    TERM_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    DETACH_ON_DISCONNECT_FIELD_NUMBER: _ClassVar[int]
    REPLAY_BYTES_FIELD_NUMBER: _ClassVar[int]
    enabled: bool
    rows: int
    cols: int
    term: str
    session_id: str
    detach_on_disconnect: bool
    replay_bytes: int
    def __init__(self, enabled: _Optional[bool] = ..., rows: _Optional[int] = ..., cols: _Optional[int] = ..., term: _Optional[str] = ..., session_id: _Optional[str] = ..., detach_on_disconnect: _Optional[bool] = ..., replay_bytes: _Optional[int] = ...) -> None: ...

class SandboxInfo(_message.Message):
    __slots__ = ("id", "name", "state", "parent_checkpoint_id", "epoch_id", "vcpu_count", "mem_size_mib", "created_at_unix_ms", "labels", "vmm_pid", "exit_reason", "serial_log_tail", "rollback_count", "last_rollback_us", "network", "workspace", "disk")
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
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    WORKSPACE_FIELD_NUMBER: _ClassVar[int]
    DISK_FIELD_NUMBER: _ClassVar[int]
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
    network: SandboxNetworkInfo
    workspace: SandboxWorkspaceInfo
    disk: SandboxDiskInfo
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., state: _Optional[_Union[SandboxState, str]] = ..., parent_checkpoint_id: _Optional[str] = ..., epoch_id: _Optional[int] = ..., vcpu_count: _Optional[int] = ..., mem_size_mib: _Optional[int] = ..., created_at_unix_ms: _Optional[int] = ..., labels: _Optional[_Mapping[str, str]] = ..., vmm_pid: _Optional[int] = ..., exit_reason: _Optional[str] = ..., serial_log_tail: _Optional[str] = ..., rollback_count: _Optional[int] = ..., last_rollback_us: _Optional[int] = ..., network: _Optional[_Union[SandboxNetworkInfo, _Mapping]] = ..., workspace: _Optional[_Union[SandboxWorkspaceInfo, _Mapping]] = ..., disk: _Optional[_Union[SandboxDiskInfo, _Mapping]] = ...) -> None: ...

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
    __slots__ = ("name", "vcpu_count", "mem_size_mib", "env", "labels", "assets_dir", "boot_timeout_ms", "network", "workspace", "disk")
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
    DISK_FIELD_NUMBER: _ClassVar[int]
    name: str
    vcpu_count: int
    mem_size_mib: int
    env: _containers.ScalarMap[str, str]
    labels: _containers.ScalarMap[str, str]
    assets_dir: str
    boot_timeout_ms: int
    network: NetworkConfig
    workspace: WorkspaceConfig
    disk: PersistentDiskConfig
    def __init__(self, name: _Optional[str] = ..., vcpu_count: _Optional[int] = ..., mem_size_mib: _Optional[int] = ..., env: _Optional[_Mapping[str, str]] = ..., labels: _Optional[_Mapping[str, str]] = ..., assets_dir: _Optional[str] = ..., boot_timeout_ms: _Optional[int] = ..., network: _Optional[_Union[NetworkConfig, _Mapping]] = ..., workspace: _Optional[_Union[WorkspaceConfig, _Mapping]] = ..., disk: _Optional[_Union[PersistentDiskConfig, _Mapping]] = ...) -> None: ...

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

class PtyResizeRequest(_message.Message):
    __slots__ = ("cols", "rows")
    COLS_FIELD_NUMBER: _ClassVar[int]
    ROWS_FIELD_NUMBER: _ClassVar[int]
    cols: int
    rows: int
    def __init__(self, cols: _Optional[int] = ..., rows: _Optional[int] = ...) -> None: ...

class RunInteractiveRequest(_message.Message):
    __slots__ = ("start", "stdin", "stdin_eof", "resize")
    START_FIELD_NUMBER: _ClassVar[int]
    STDIN_FIELD_NUMBER: _ClassVar[int]
    STDIN_EOF_FIELD_NUMBER: _ClassVar[int]
    RESIZE_FIELD_NUMBER: _ClassVar[int]
    start: RunCommandRequest
    stdin: bytes
    stdin_eof: bool
    resize: PtyResizeRequest
    def __init__(self, start: _Optional[_Union[RunCommandRequest, _Mapping]] = ..., stdin: _Optional[bytes] = ..., stdin_eof: _Optional[bool] = ..., resize: _Optional[_Union[PtyResizeRequest, _Mapping]] = ...) -> None: ...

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
    __slots__ = ("checkpoint_id", "name", "labels", "prewarm_hot_pages", "network", "workspace", "disk")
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
    DISK_FIELD_NUMBER: _ClassVar[int]
    checkpoint_id: str
    name: str
    labels: _containers.ScalarMap[str, str]
    prewarm_hot_pages: bool
    network: NetworkConfig
    workspace: WorkspaceConfig
    disk: PersistentDiskConfig
    def __init__(self, checkpoint_id: _Optional[str] = ..., name: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., prewarm_hot_pages: _Optional[bool] = ..., network: _Optional[_Union[NetworkConfig, _Mapping]] = ..., workspace: _Optional[_Union[WorkspaceConfig, _Mapping]] = ..., disk: _Optional[_Union[PersistentDiskConfig, _Mapping]] = ...) -> None: ...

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

class WorkspaceCommitInfo(_message.Message):
    __slots__ = ("commit_id", "tree_id", "parents", "message", "author", "created_at_unix_ms", "metadata")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    COMMIT_ID_FIELD_NUMBER: _ClassVar[int]
    TREE_ID_FIELD_NUMBER: _ClassVar[int]
    PARENTS_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTHOR_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    commit_id: str
    tree_id: str
    parents: _containers.RepeatedScalarFieldContainer[str]
    message: str
    author: str
    created_at_unix_ms: int
    metadata: _containers.ScalarMap[str, str]
    def __init__(self, commit_id: _Optional[str] = ..., tree_id: _Optional[str] = ..., parents: _Optional[_Iterable[str]] = ..., message: _Optional[str] = ..., author: _Optional[str] = ..., created_at_unix_ms: _Optional[int] = ..., metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class WorkspaceBranchInfo(_message.Message):
    __slots__ = ("name", "head_commit_id", "tree_id", "message", "created_at_unix_ms", "metadata")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    NAME_FIELD_NUMBER: _ClassVar[int]
    HEAD_COMMIT_ID_FIELD_NUMBER: _ClassVar[int]
    TREE_ID_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    name: str
    head_commit_id: str
    tree_id: str
    message: str
    created_at_unix_ms: int
    metadata: _containers.ScalarMap[str, str]
    def __init__(self, name: _Optional[str] = ..., head_commit_id: _Optional[str] = ..., tree_id: _Optional[str] = ..., message: _Optional[str] = ..., created_at_unix_ms: _Optional[int] = ..., metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class WorkspaceDiffEntry(_message.Message):
    __slots__ = ("path", "kind", "old_kind", "new_kind", "old_size", "new_size")
    PATH_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    OLD_KIND_FIELD_NUMBER: _ClassVar[int]
    NEW_KIND_FIELD_NUMBER: _ClassVar[int]
    OLD_SIZE_FIELD_NUMBER: _ClassVar[int]
    NEW_SIZE_FIELD_NUMBER: _ClassVar[int]
    path: str
    kind: WorkspaceDiffKind
    old_kind: str
    new_kind: str
    old_size: int
    new_size: int
    def __init__(self, path: _Optional[str] = ..., kind: _Optional[_Union[WorkspaceDiffKind, str]] = ..., old_kind: _Optional[str] = ..., new_kind: _Optional[str] = ..., old_size: _Optional[int] = ..., new_size: _Optional[int] = ...) -> None: ...

class WorkspaceDiffStats(_message.Message):
    __slots__ = ("added", "deleted", "modified", "bytes_added", "bytes_deleted")
    ADDED_FIELD_NUMBER: _ClassVar[int]
    DELETED_FIELD_NUMBER: _ClassVar[int]
    MODIFIED_FIELD_NUMBER: _ClassVar[int]
    BYTES_ADDED_FIELD_NUMBER: _ClassVar[int]
    BYTES_DELETED_FIELD_NUMBER: _ClassVar[int]
    added: int
    deleted: int
    modified: int
    bytes_added: int
    bytes_deleted: int
    def __init__(self, added: _Optional[int] = ..., deleted: _Optional[int] = ..., modified: _Optional[int] = ..., bytes_added: _Optional[int] = ..., bytes_deleted: _Optional[int] = ...) -> None: ...

class WorkspaceDriftEntry(_message.Message):
    __slots__ = ("path", "reason")
    PATH_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    path: str
    reason: str
    def __init__(self, path: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class SnapshotWorkspaceRequest(_message.Message):
    __slots__ = ("host_path", "branch", "message", "author", "git_repo")
    HOST_PATH_FIELD_NUMBER: _ClassVar[int]
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTHOR_FIELD_NUMBER: _ClassVar[int]
    GIT_REPO_FIELD_NUMBER: _ClassVar[int]
    host_path: str
    branch: str
    message: str
    author: str
    git_repo: bool
    def __init__(self, host_path: _Optional[str] = ..., branch: _Optional[str] = ..., message: _Optional[str] = ..., author: _Optional[str] = ..., git_repo: _Optional[bool] = ...) -> None: ...

class SnapshotWorkspaceResponse(_message.Message):
    __slots__ = ("branch", "commit", "file_count", "total_bytes", "new_blobs", "reused_blobs", "git_head_oid", "git_branch", "git_is_clean")
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    COMMIT_FIELD_NUMBER: _ClassVar[int]
    FILE_COUNT_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    NEW_BLOBS_FIELD_NUMBER: _ClassVar[int]
    REUSED_BLOBS_FIELD_NUMBER: _ClassVar[int]
    GIT_HEAD_OID_FIELD_NUMBER: _ClassVar[int]
    GIT_BRANCH_FIELD_NUMBER: _ClassVar[int]
    GIT_IS_CLEAN_FIELD_NUMBER: _ClassVar[int]
    branch: str
    commit: WorkspaceCommitInfo
    file_count: int
    total_bytes: int
    new_blobs: int
    reused_blobs: int
    git_head_oid: str
    git_branch: str
    git_is_clean: bool
    def __init__(self, branch: _Optional[str] = ..., commit: _Optional[_Union[WorkspaceCommitInfo, _Mapping]] = ..., file_count: _Optional[int] = ..., total_bytes: _Optional[int] = ..., new_blobs: _Optional[int] = ..., reused_blobs: _Optional[int] = ..., git_head_oid: _Optional[str] = ..., git_branch: _Optional[str] = ..., git_is_clean: _Optional[bool] = ...) -> None: ...

class ListWorkspaceBranchesRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListWorkspaceBranchesResponse(_message.Message):
    __slots__ = ("branches",)
    BRANCHES_FIELD_NUMBER: _ClassVar[int]
    branches: _containers.RepeatedCompositeFieldContainer[WorkspaceBranchInfo]
    def __init__(self, branches: _Optional[_Iterable[_Union[WorkspaceBranchInfo, _Mapping]]] = ...) -> None: ...

class ForkWorkspaceBranchRequest(_message.Message):
    __slots__ = ("source_branch", "new_branch")
    SOURCE_BRANCH_FIELD_NUMBER: _ClassVar[int]
    NEW_BRANCH_FIELD_NUMBER: _ClassVar[int]
    source_branch: str
    new_branch: str
    def __init__(self, source_branch: _Optional[str] = ..., new_branch: _Optional[str] = ...) -> None: ...

class ForkWorkspaceBranchResponse(_message.Message):
    __slots__ = ("branch",)
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    branch: WorkspaceBranchInfo
    def __init__(self, branch: _Optional[_Union[WorkspaceBranchInfo, _Mapping]] = ...) -> None: ...

class DeleteWorkspaceBranchRequest(_message.Message):
    __slots__ = ("branch",)
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    branch: str
    def __init__(self, branch: _Optional[str] = ...) -> None: ...

class DeleteWorkspaceBranchResponse(_message.Message):
    __slots__ = ("branch",)
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    branch: str
    def __init__(self, branch: _Optional[str] = ...) -> None: ...

class DiffWorkspaceRequest(_message.Message):
    __slots__ = ("base_ref", "target_ref", "include_patch", "context_lines")
    BASE_REF_FIELD_NUMBER: _ClassVar[int]
    TARGET_REF_FIELD_NUMBER: _ClassVar[int]
    INCLUDE_PATCH_FIELD_NUMBER: _ClassVar[int]
    CONTEXT_LINES_FIELD_NUMBER: _ClassVar[int]
    base_ref: str
    target_ref: str
    include_patch: bool
    context_lines: int
    def __init__(self, base_ref: _Optional[str] = ..., target_ref: _Optional[str] = ..., include_patch: _Optional[bool] = ..., context_lines: _Optional[int] = ...) -> None: ...

class DiffWorkspaceResponse(_message.Message):
    __slots__ = ("base_tree", "target_tree", "entries", "stats", "unified_patch")
    BASE_TREE_FIELD_NUMBER: _ClassVar[int]
    TARGET_TREE_FIELD_NUMBER: _ClassVar[int]
    ENTRIES_FIELD_NUMBER: _ClassVar[int]
    STATS_FIELD_NUMBER: _ClassVar[int]
    UNIFIED_PATCH_FIELD_NUMBER: _ClassVar[int]
    base_tree: str
    target_tree: str
    entries: _containers.RepeatedCompositeFieldContainer[WorkspaceDiffEntry]
    stats: WorkspaceDiffStats
    unified_patch: str
    def __init__(self, base_tree: _Optional[str] = ..., target_tree: _Optional[str] = ..., entries: _Optional[_Iterable[_Union[WorkspaceDiffEntry, _Mapping]]] = ..., stats: _Optional[_Union[WorkspaceDiffStats, _Mapping]] = ..., unified_patch: _Optional[str] = ...) -> None: ...

class SyncWorkspaceToSandboxRequest(_message.Message):
    __slots__ = ("sandbox_id", "branch", "guest_path", "full_sync")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    FULL_SYNC_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    branch: str
    guest_path: str
    full_sync: bool
    def __init__(self, sandbox_id: _Optional[str] = ..., branch: _Optional[str] = ..., guest_path: _Optional[str] = ..., full_sync: _Optional[bool] = ...) -> None: ...

class SyncWorkspaceToSandboxResponse(_message.Message):
    __slots__ = ("branch", "commit_id", "tree_id", "guest_path", "incremental", "written_entries", "deleted_entries", "unchanged_entries", "bytes_transferred")
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    COMMIT_ID_FIELD_NUMBER: _ClassVar[int]
    TREE_ID_FIELD_NUMBER: _ClassVar[int]
    GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    INCREMENTAL_FIELD_NUMBER: _ClassVar[int]
    WRITTEN_ENTRIES_FIELD_NUMBER: _ClassVar[int]
    DELETED_ENTRIES_FIELD_NUMBER: _ClassVar[int]
    UNCHANGED_ENTRIES_FIELD_NUMBER: _ClassVar[int]
    BYTES_TRANSFERRED_FIELD_NUMBER: _ClassVar[int]
    branch: str
    commit_id: str
    tree_id: str
    guest_path: str
    incremental: bool
    written_entries: int
    deleted_entries: int
    unchanged_entries: int
    bytes_transferred: int
    def __init__(self, branch: _Optional[str] = ..., commit_id: _Optional[str] = ..., tree_id: _Optional[str] = ..., guest_path: _Optional[str] = ..., incremental: _Optional[bool] = ..., written_entries: _Optional[int] = ..., deleted_entries: _Optional[int] = ..., unchanged_entries: _Optional[int] = ..., bytes_transferred: _Optional[int] = ...) -> None: ...

class SyncWorkspaceFromSandboxRequest(_message.Message):
    __slots__ = ("sandbox_id", "branch", "guest_path", "message", "author")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    GUEST_PATH_FIELD_NUMBER: _ClassVar[int]
    MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTHOR_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    branch: str
    guest_path: str
    message: str
    author: str
    def __init__(self, sandbox_id: _Optional[str] = ..., branch: _Optional[str] = ..., guest_path: _Optional[str] = ..., message: _Optional[str] = ..., author: _Optional[str] = ...) -> None: ...

class SyncWorkspaceFromSandboxResponse(_message.Message):
    __slots__ = ("branch", "commit", "parent_commit_id", "file_count", "total_bytes", "new_blobs", "reused_blobs", "diff_from_parent")
    BRANCH_FIELD_NUMBER: _ClassVar[int]
    COMMIT_FIELD_NUMBER: _ClassVar[int]
    PARENT_COMMIT_ID_FIELD_NUMBER: _ClassVar[int]
    FILE_COUNT_FIELD_NUMBER: _ClassVar[int]
    TOTAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    NEW_BLOBS_FIELD_NUMBER: _ClassVar[int]
    REUSED_BLOBS_FIELD_NUMBER: _ClassVar[int]
    DIFF_FROM_PARENT_FIELD_NUMBER: _ClassVar[int]
    branch: str
    commit: WorkspaceCommitInfo
    parent_commit_id: str
    file_count: int
    total_bytes: int
    new_blobs: int
    reused_blobs: int
    diff_from_parent: WorkspaceDiffStats
    def __init__(self, branch: _Optional[str] = ..., commit: _Optional[_Union[WorkspaceCommitInfo, _Mapping]] = ..., parent_commit_id: _Optional[str] = ..., file_count: _Optional[int] = ..., total_bytes: _Optional[int] = ..., new_blobs: _Optional[int] = ..., reused_blobs: _Optional[int] = ..., diff_from_parent: _Optional[_Union[WorkspaceDiffStats, _Mapping]] = ...) -> None: ...

class MergeBackWorkspaceRequest(_message.Message):
    __slots__ = ("base_ref", "target_ref", "host_dir", "dry_run", "drift_policy", "git_mode", "git_branch", "git_base_rev", "git_allow_dirty", "commit_message", "author_name", "author_email")
    BASE_REF_FIELD_NUMBER: _ClassVar[int]
    TARGET_REF_FIELD_NUMBER: _ClassVar[int]
    HOST_DIR_FIELD_NUMBER: _ClassVar[int]
    DRY_RUN_FIELD_NUMBER: _ClassVar[int]
    DRIFT_POLICY_FIELD_NUMBER: _ClassVar[int]
    GIT_MODE_FIELD_NUMBER: _ClassVar[int]
    GIT_BRANCH_FIELD_NUMBER: _ClassVar[int]
    GIT_BASE_REV_FIELD_NUMBER: _ClassVar[int]
    GIT_ALLOW_DIRTY_FIELD_NUMBER: _ClassVar[int]
    COMMIT_MESSAGE_FIELD_NUMBER: _ClassVar[int]
    AUTHOR_NAME_FIELD_NUMBER: _ClassVar[int]
    AUTHOR_EMAIL_FIELD_NUMBER: _ClassVar[int]
    base_ref: str
    target_ref: str
    host_dir: str
    dry_run: bool
    drift_policy: WorkspaceDriftPolicy
    git_mode: WorkspaceGitMergeMode
    git_branch: str
    git_base_rev: str
    git_allow_dirty: bool
    commit_message: str
    author_name: str
    author_email: str
    def __init__(self, base_ref: _Optional[str] = ..., target_ref: _Optional[str] = ..., host_dir: _Optional[str] = ..., dry_run: _Optional[bool] = ..., drift_policy: _Optional[_Union[WorkspaceDriftPolicy, str]] = ..., git_mode: _Optional[_Union[WorkspaceGitMergeMode, str]] = ..., git_branch: _Optional[str] = ..., git_base_rev: _Optional[str] = ..., git_allow_dirty: _Optional[bool] = ..., commit_message: _Optional[str] = ..., author_name: _Optional[str] = ..., author_email: _Optional[str] = ...) -> None: ...

class MergeBackWorkspaceResponse(_message.Message):
    __slots__ = ("applied", "dry_run", "base_tree", "target_tree", "stats", "unified_patch", "conflicting_drift", "non_conflicting_drift", "git_branch", "git_commit_oid")
    APPLIED_FIELD_NUMBER: _ClassVar[int]
    DRY_RUN_FIELD_NUMBER: _ClassVar[int]
    BASE_TREE_FIELD_NUMBER: _ClassVar[int]
    TARGET_TREE_FIELD_NUMBER: _ClassVar[int]
    STATS_FIELD_NUMBER: _ClassVar[int]
    UNIFIED_PATCH_FIELD_NUMBER: _ClassVar[int]
    CONFLICTING_DRIFT_FIELD_NUMBER: _ClassVar[int]
    NON_CONFLICTING_DRIFT_FIELD_NUMBER: _ClassVar[int]
    GIT_BRANCH_FIELD_NUMBER: _ClassVar[int]
    GIT_COMMIT_OID_FIELD_NUMBER: _ClassVar[int]
    applied: bool
    dry_run: bool
    base_tree: str
    target_tree: str
    stats: WorkspaceDiffStats
    unified_patch: str
    conflicting_drift: _containers.RepeatedCompositeFieldContainer[WorkspaceDriftEntry]
    non_conflicting_drift: _containers.RepeatedCompositeFieldContainer[WorkspaceDriftEntry]
    git_branch: str
    git_commit_oid: str
    def __init__(self, applied: _Optional[bool] = ..., dry_run: _Optional[bool] = ..., base_tree: _Optional[str] = ..., target_tree: _Optional[str] = ..., stats: _Optional[_Union[WorkspaceDiffStats, _Mapping]] = ..., unified_patch: _Optional[str] = ..., conflicting_drift: _Optional[_Iterable[_Union[WorkspaceDriftEntry, _Mapping]]] = ..., non_conflicting_drift: _Optional[_Iterable[_Union[WorkspaceDriftEntry, _Mapping]]] = ..., git_branch: _Optional[str] = ..., git_commit_oid: _Optional[str] = ...) -> None: ...

class DiskInfo(_message.Message):
    __slots__ = ("id", "logical_bytes", "allocated_bytes", "created_at_unix_ms", "label", "attached_sandbox_id", "snapshots")
    ID_FIELD_NUMBER: _ClassVar[int]
    LOGICAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    ALLOCATED_BYTES_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    ATTACHED_SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOTS_FIELD_NUMBER: _ClassVar[int]
    id: str
    logical_bytes: int
    allocated_bytes: int
    created_at_unix_ms: int
    label: str
    attached_sandbox_id: str
    snapshots: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, id: _Optional[str] = ..., logical_bytes: _Optional[int] = ..., allocated_bytes: _Optional[int] = ..., created_at_unix_ms: _Optional[int] = ..., label: _Optional[str] = ..., attached_sandbox_id: _Optional[str] = ..., snapshots: _Optional[_Iterable[str]] = ...) -> None: ...

class CreateDiskRequest(_message.Message):
    __slots__ = ("id", "size_bytes", "label")
    ID_FIELD_NUMBER: _ClassVar[int]
    SIZE_BYTES_FIELD_NUMBER: _ClassVar[int]
    LABEL_FIELD_NUMBER: _ClassVar[int]
    id: str
    size_bytes: int
    label: str
    def __init__(self, id: _Optional[str] = ..., size_bytes: _Optional[int] = ..., label: _Optional[str] = ...) -> None: ...

class CreateDiskResponse(_message.Message):
    __slots__ = ("disk",)
    DISK_FIELD_NUMBER: _ClassVar[int]
    disk: DiskInfo
    def __init__(self, disk: _Optional[_Union[DiskInfo, _Mapping]] = ...) -> None: ...

class GetDiskRequest(_message.Message):
    __slots__ = ("disk_id",)
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    def __init__(self, disk_id: _Optional[str] = ...) -> None: ...

class GetDiskResponse(_message.Message):
    __slots__ = ("disk",)
    DISK_FIELD_NUMBER: _ClassVar[int]
    disk: DiskInfo
    def __init__(self, disk: _Optional[_Union[DiskInfo, _Mapping]] = ...) -> None: ...

class ListDisksRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListDisksResponse(_message.Message):
    __slots__ = ("disks",)
    DISKS_FIELD_NUMBER: _ClassVar[int]
    disks: _containers.RepeatedCompositeFieldContainer[DiskInfo]
    def __init__(self, disks: _Optional[_Iterable[_Union[DiskInfo, _Mapping]]] = ...) -> None: ...

class DeleteDiskRequest(_message.Message):
    __slots__ = ("disk_id",)
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    def __init__(self, disk_id: _Optional[str] = ...) -> None: ...

class DeleteDiskResponse(_message.Message):
    __slots__ = ("disk_id",)
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    def __init__(self, disk_id: _Optional[str] = ...) -> None: ...

class SnapshotDiskRequest(_message.Message):
    __slots__ = ("disk_id", "snapshot_id")
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    snapshot_id: str
    def __init__(self, disk_id: _Optional[str] = ..., snapshot_id: _Optional[str] = ...) -> None: ...

class SnapshotDiskResponse(_message.Message):
    __slots__ = ("disk_id", "snapshot_id", "clone_method", "logical_bytes", "allocated_bytes")
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    CLONE_METHOD_FIELD_NUMBER: _ClassVar[int]
    LOGICAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    ALLOCATED_BYTES_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    snapshot_id: str
    clone_method: DiskCloneMethod
    logical_bytes: int
    allocated_bytes: int
    def __init__(self, disk_id: _Optional[str] = ..., snapshot_id: _Optional[str] = ..., clone_method: _Optional[_Union[DiskCloneMethod, str]] = ..., logical_bytes: _Optional[int] = ..., allocated_bytes: _Optional[int] = ...) -> None: ...

class CloneDiskRequest(_message.Message):
    __slots__ = ("source_disk_id", "source_snapshot_id", "new_disk_id")
    SOURCE_DISK_ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    NEW_DISK_ID_FIELD_NUMBER: _ClassVar[int]
    source_disk_id: str
    source_snapshot_id: str
    new_disk_id: str
    def __init__(self, source_disk_id: _Optional[str] = ..., source_snapshot_id: _Optional[str] = ..., new_disk_id: _Optional[str] = ...) -> None: ...

class CloneDiskResponse(_message.Message):
    __slots__ = ("disk", "clone_method")
    DISK_FIELD_NUMBER: _ClassVar[int]
    CLONE_METHOD_FIELD_NUMBER: _ClassVar[int]
    disk: DiskInfo
    clone_method: DiskCloneMethod
    def __init__(self, disk: _Optional[_Union[DiskInfo, _Mapping]] = ..., clone_method: _Optional[_Union[DiskCloneMethod, str]] = ...) -> None: ...

class RollbackDiskRequest(_message.Message):
    __slots__ = ("disk_id", "snapshot_id")
    DISK_ID_FIELD_NUMBER: _ClassVar[int]
    SNAPSHOT_ID_FIELD_NUMBER: _ClassVar[int]
    disk_id: str
    snapshot_id: str
    def __init__(self, disk_id: _Optional[str] = ..., snapshot_id: _Optional[str] = ...) -> None: ...

class RollbackDiskResponse(_message.Message):
    __slots__ = ("disk", "clone_method")
    DISK_FIELD_NUMBER: _ClassVar[int]
    CLONE_METHOD_FIELD_NUMBER: _ClassVar[int]
    disk: DiskInfo
    clone_method: DiskCloneMethod
    def __init__(self, disk: _Optional[_Union[DiskInfo, _Mapping]] = ..., clone_method: _Optional[_Union[DiskCloneMethod, str]] = ...) -> None: ...

class CacheBaseInfo(_message.Message):
    __slots__ = ("key", "digest_sha256", "logical_bytes", "allocated_bytes", "block_size")
    KEY_FIELD_NUMBER: _ClassVar[int]
    DIGEST_SHA256_FIELD_NUMBER: _ClassVar[int]
    LOGICAL_BYTES_FIELD_NUMBER: _ClassVar[int]
    ALLOCATED_BYTES_FIELD_NUMBER: _ClassVar[int]
    BLOCK_SIZE_FIELD_NUMBER: _ClassVar[int]
    key: str
    digest_sha256: str
    logical_bytes: int
    allocated_bytes: int
    block_size: int
    def __init__(self, key: _Optional[str] = ..., digest_sha256: _Optional[str] = ..., logical_bytes: _Optional[int] = ..., allocated_bytes: _Optional[int] = ..., block_size: _Optional[int] = ...) -> None: ...

class PromoteCacheBaseRequest(_message.Message):
    __slots__ = ("source_disk_id", "cache_key")
    SOURCE_DISK_ID_FIELD_NUMBER: _ClassVar[int]
    CACHE_KEY_FIELD_NUMBER: _ClassVar[int]
    source_disk_id: str
    cache_key: str
    def __init__(self, source_disk_id: _Optional[str] = ..., cache_key: _Optional[str] = ...) -> None: ...

class PromoteCacheBaseResponse(_message.Message):
    __slots__ = ("cache",)
    CACHE_FIELD_NUMBER: _ClassVar[int]
    cache: CacheBaseInfo
    def __init__(self, cache: _Optional[_Union[CacheBaseInfo, _Mapping]] = ...) -> None: ...

class ListCacheBasesRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListCacheBasesResponse(_message.Message):
    __slots__ = ("caches",)
    CACHES_FIELD_NUMBER: _ClassVar[int]
    caches: _containers.RepeatedCompositeFieldContainer[CacheBaseInfo]
    def __init__(self, caches: _Optional[_Iterable[_Union[CacheBaseInfo, _Mapping]]] = ...) -> None: ...

class DeleteCacheBaseRequest(_message.Message):
    __slots__ = ("cache_key",)
    CACHE_KEY_FIELD_NUMBER: _ClassVar[int]
    cache_key: str
    def __init__(self, cache_key: _Optional[str] = ...) -> None: ...

class DeleteCacheBaseResponse(_message.Message):
    __slots__ = ("cache_key", "deleted")
    CACHE_KEY_FIELD_NUMBER: _ClassVar[int]
    DELETED_FIELD_NUMBER: _ClassVar[int]
    cache_key: str
    deleted: bool
    def __init__(self, cache_key: _Optional[str] = ..., deleted: _Optional[bool] = ...) -> None: ...

class PtySessionInfo(_message.Message):
    __slots__ = ("session_id", "sandbox_id", "state", "argv", "cols", "rows", "term", "created_at_unix_ms", "last_attached_unix_ms", "buffered_bytes", "exit", "detach_on_disconnect")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    ARGV_FIELD_NUMBER: _ClassVar[int]
    COLS_FIELD_NUMBER: _ClassVar[int]
    ROWS_FIELD_NUMBER: _ClassVar[int]
    TERM_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    LAST_ATTACHED_UNIX_MS_FIELD_NUMBER: _ClassVar[int]
    BUFFERED_BYTES_FIELD_NUMBER: _ClassVar[int]
    EXIT_FIELD_NUMBER: _ClassVar[int]
    DETACH_ON_DISCONNECT_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    sandbox_id: str
    state: PtySessionState
    argv: _containers.RepeatedScalarFieldContainer[str]
    cols: int
    rows: int
    term: str
    created_at_unix_ms: int
    last_attached_unix_ms: int
    buffered_bytes: int
    exit: CommandExit
    detach_on_disconnect: bool
    def __init__(self, session_id: _Optional[str] = ..., sandbox_id: _Optional[str] = ..., state: _Optional[_Union[PtySessionState, str]] = ..., argv: _Optional[_Iterable[str]] = ..., cols: _Optional[int] = ..., rows: _Optional[int] = ..., term: _Optional[str] = ..., created_at_unix_ms: _Optional[int] = ..., last_attached_unix_ms: _Optional[int] = ..., buffered_bytes: _Optional[int] = ..., exit: _Optional[_Union[CommandExit, _Mapping]] = ..., detach_on_disconnect: _Optional[bool] = ...) -> None: ...

class ListPtySessionsRequest(_message.Message):
    __slots__ = ("sandbox_id",)
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    def __init__(self, sandbox_id: _Optional[str] = ...) -> None: ...

class ListPtySessionsResponse(_message.Message):
    __slots__ = ("sessions",)
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    sessions: _containers.RepeatedCompositeFieldContainer[PtySessionInfo]
    def __init__(self, sessions: _Optional[_Iterable[_Union[PtySessionInfo, _Mapping]]] = ...) -> None: ...

class ClosePtySessionRequest(_message.Message):
    __slots__ = ("sandbox_id", "session_id", "signal")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    session_id: str
    signal: int
    def __init__(self, sandbox_id: _Optional[str] = ..., session_id: _Optional[str] = ..., signal: _Optional[int] = ...) -> None: ...

class ClosePtySessionResponse(_message.Message):
    __slots__ = ("sandbox_id", "session_id", "closed")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    CLOSED_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    session_id: str
    closed: bool
    def __init__(self, sandbox_id: _Optional[str] = ..., session_id: _Optional[str] = ..., closed: _Optional[bool] = ...) -> None: ...

class UpdateSandboxNetworkRequest(_message.Message):
    __slots__ = ("sandbox_id", "network")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    network: NetworkConfig
    def __init__(self, sandbox_id: _Optional[str] = ..., network: _Optional[_Union[NetworkConfig, _Mapping]] = ...) -> None: ...

class UpdateSandboxNetworkResponse(_message.Message):
    __slots__ = ("sandbox", "network")
    SANDBOX_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    sandbox: SandboxInfo
    network: SandboxNetworkInfo
    def __init__(self, sandbox: _Optional[_Union[SandboxInfo, _Mapping]] = ..., network: _Optional[_Union[SandboxNetworkInfo, _Mapping]] = ...) -> None: ...

class ReloadSecretsRequest(_message.Message):
    __slots__ = ("sandbox_id", "secrets")
    SANDBOX_ID_FIELD_NUMBER: _ClassVar[int]
    SECRETS_FIELD_NUMBER: _ClassVar[int]
    sandbox_id: str
    secrets: _containers.RepeatedCompositeFieldContainer[SecretPlaceholderConfig]
    def __init__(self, sandbox_id: _Optional[str] = ..., secrets: _Optional[_Iterable[_Union[SecretPlaceholderConfig, _Mapping]]] = ...) -> None: ...

class ReloadSecretsResponse(_message.Message):
    __slots__ = ("sandbox", "network", "reloaded_secret_names")
    SANDBOX_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    RELOADED_SECRET_NAMES_FIELD_NUMBER: _ClassVar[int]
    sandbox: SandboxInfo
    network: SandboxNetworkInfo
    reloaded_secret_names: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, sandbox: _Optional[_Union[SandboxInfo, _Mapping]] = ..., network: _Optional[_Union[SandboxNetworkInfo, _Mapping]] = ..., reloaded_secret_names: _Optional[_Iterable[str]] = ...) -> None: ...

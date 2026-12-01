//! MCP tool schemas, dispatch, and bounded stream output truncation.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use pumice_proto::v1::{
    CheckpointInfo, CloneDiskRequest, ClosePtySessionRequest, CommandExit, CommandExitStatus,
    CopyFormat, CopyFromSandboxRequest, CopyToSandboxHeader, CopyToSandboxRequest,
    CreateCheckpointRequest, CreateDiskRequest, CreateSandboxRequest, DeleteDiskRequest,
    DeleteWorkspaceBranchRequest, DiffWorkspaceRequest, ForkSandboxRequest,
    ForkWorkspaceBranchRequest, GetCapabilitiesRequest, GetDiskRequest, GetSandboxRequest,
    ListCheckpointsRequest, ListDisksRequest, ListPtySessionsRequest, ListSandboxesRequest,
    ListWorkspaceBranchesRequest, MergeBackWorkspaceRequest, NetworkConfig, PersistentDiskConfig,
    ProxyUpstreamTlsMode, ReloadSecretsRequest, RemoveCheckpointRequest, RemoveSandboxRequest,
    RollbackDiskRequest, RollbackSandboxRequest, RunCommandRequest, SecretPlaceholderConfig,
    SnapshotDiskRequest, SnapshotWorkspaceRequest, SyncWorkspaceFromSandboxRequest,
    SyncWorkspaceToSandboxRequest, UpdateSandboxNetworkRequest, WorkspaceConfig,
    WorkspaceDiffEntry, WorkspaceDriftEntry, WorkspaceDriftPolicy, WorkspaceGitMergeMode,
    copy_from_sandbox_response, copy_to_sandbox_request, run_command_event,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::archive::{
    COPY_CHUNK_BYTES, DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits,
    copy_from_sandbox, copy_to_sandbox,
};
use crate::client::connect_uds;
use crate::commands::resolve_host_path_string;
use crate::image_build::{gc_images, inspect_image, list_images, remove_image, resolve_images_dir};
use crate::output::{
    CapabilitiesView, CheckpointView, CloneDiskView, CopyView, CreateCheckpointView,
    CreateDiskView, CreateSandboxView, DiskView, ForkSandboxView, PtySessionView, RollbackDiskView,
    RollbackSandboxView, SandboxNetworkView, SandboxView, SnapshotDiskView, WorkspaceBranchView,
    WorkspaceCommitView, WorkspaceDiffEntryView, WorkspaceDiffStatsView, WorkspaceDriftEntryView,
    exit_status_name,
};

/// Default per-stream capture limit in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Default command timeout in milliseconds (60 seconds).
pub const DEFAULT_MCP_TIMEOUT_MS: u64 = 60_000;

/// Maximum permitted command timeout in milliseconds (600 seconds).
pub const MAX_MCP_TIMEOUT_MS: u64 = 600_000;

/// Hard maximum output capture limit in agent profile (4 MiB).
const HARD_MAX_AGENT_EXEC_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Default read limit for `sandbox_read_file` in agent profile (1 MiB).
const DEFAULT_AGENT_READ_FILE_BYTES: u64 = 1024 * 1024;

/// Hard maximum read limit for `sandbox_read_file` in agent profile (16 MiB).
const HARD_MAX_AGENT_READ_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Canonical 7-tool policy-safe surface exposed by `--profile agent` and remote `POST /mcp`.
pub const AGENT_TOOL_NAMES: &[&str] = &[
    "sandbox_exec",
    "sandbox_read_file",
    "sandbox_write_file",
    "sandbox_checkpoint",
    "sandbox_rollback",
    "sandbox_fork",
    "workspace_diff",
];

/// Return `true` if `name` is one of the 7 policy-safe agent-profile tools.
#[must_use]
pub fn is_agent_tool(name: &str) -> bool {
    AGENT_TOOL_NAMES.contains(&name)
}

/// Bounded head+tail byte accumulator for `sandbox_run` stdout/stderr capture.
#[derive(Debug)]
pub struct BoundedCapture {
    limit: usize,
    head_limit: usize,
    tail_limit: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

impl BoundedCapture {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        let head_limit = limit / 2;
        let tail_limit = limit.saturating_sub(head_limit);
        Self {
            limit,
            head_limit,
            tail_limit,
            head: Vec::new(),
            tail: Vec::new(),
            total_bytes: 0,
            truncated: false,
        }
    }

    /// Append a chunk of raw stream bytes while keeping memory bounded to `O(limit)`.
    pub fn push(&mut self, bytes: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));

        if self.limit == 0 {
            if !bytes.is_empty() {
                self.truncated = true;
            }
            return;
        }

        if !self.truncated {
            if self.head.len().saturating_add(bytes.len()) <= self.limit {
                self.head.extend_from_slice(bytes);
                return;
            }
            // Transition into truncated head+tail mode.
            let mut combined = std::mem::take(&mut self.head);
            combined.extend_from_slice(bytes);
            self.head = combined[..self.head_limit].to_vec();
            let tail_start = combined.len().saturating_sub(self.tail_limit);
            self.tail = combined[tail_start..].to_vec();
            self.truncated = true;
            return;
        }

        if self.tail_limit == 0 {
            return;
        }
        if bytes.len() >= self.tail_limit {
            self.tail.clear();
            self.tail
                .extend_from_slice(&bytes[bytes.len() - self.tail_limit..]);
        } else {
            let overflow = self
                .tail
                .len()
                .saturating_add(bytes.len())
                .saturating_sub(self.tail_limit);
            if overflow > 0 {
                self.tail.drain(..overflow);
            }
            self.tail.extend_from_slice(bytes);
        }
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Render the captured stream as lossy UTF-8, inserting a truncation marker if truncated.
    #[must_use]
    pub fn into_string_lossy(self) -> String {
        if !self.truncated {
            return String::from_utf8_lossy(&self.head).into_owned();
        }
        let kept = u64::try_from(self.head.len() + self.tail.len()).unwrap_or(u64::MAX);
        let omitted = self.total_bytes.saturating_sub(kept);
        let head_str = String::from_utf8_lossy(&self.head);
        let tail_str = String::from_utf8_lossy(&self.tail);
        format!("{head_str}\n... [truncated {omitted} bytes] ...\n{tail_str}")
    }
}

/// Return all MCP tool definitions exposed by `pumice mcp`.
#[must_use]
fn mcp_tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    let mut schema = json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false,
    });
    if !required.is_empty()
        && let Some(obj) = schema.as_object_mut()
    {
        obj.insert("required".to_string(), json!(required));
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
    })
}

pub fn tool_definitions() -> Value {
    let s = || json!({ "type": "string" });
    let b = || json!({ "type": "boolean" });
    let smap = || json!({ "type": "object", "additionalProperties": { "type": "string" } });
    let int_min = |min: u64| json!({ "type": "integer", "minimum": min });
    Value::Array(vec![
        mcp_tool(
            "sandbox_capabilities",
            "Query daemon capabilities, host KVM status, and offline asset readiness.",
            json!({}),
            &[],
        ),
        mcp_tool(
            "sandbox_create",
            "Boot a fresh isolated microVM sandbox from the offline base image.",
            json!({
                "name": s(),
                "vcpus": int_min(1),
                "mem_mib": int_min(64),
                "cold": b(),
                "assets_dir": s(),
                "env": smap(),
                "labels": smap(),
                "boot_timeout_ms": int_min(1),
                "network": network_schema(),
                "workspace": workspace_schema(),
                "disk": disk_schema(),
            }),
            &[],
        ),
        mcp_tool(
            "sandbox_list",
            "List active and recently failed sandboxes.",
            json!({ "parent_checkpoint_id": s(), "labels": smap() }),
            &[],
        ),
        mcp_tool(
            "sandbox_get",
            "Inspect detailed metadata and state for a single sandbox.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_run",
            "Execute a non-interactive command inside a sandbox with bounded stdout/stderr capture and timeout/cancel propagation.",
            json!({
                "sandbox_id": s(),
                "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "cwd": s(),
                "env": smap(),
                "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000 },
                "max_output_bytes": int_min(0),
            }),
            &["sandbox_id", "argv"],
        ),
        mcp_tool(
            "sandbox_copy_to",
            "Copy a local host file or directory (as tar.gz) into a sandbox.",
            json!({ "sandbox_id": s(), "host_path": s(), "guest_path": s() }),
            &["sandbox_id", "host_path", "guest_path"],
        ),
        mcp_tool(
            "sandbox_copy_from",
            "Copy a single file or directory archive from a sandbox back to the host safely.",
            json!({
                "sandbox_id": s(),
                "guest_path": s(),
                "host_path": s(),
                "max_bytes": int_min(1),
                "max_files": int_min(1),
            }),
            &["sandbox_id", "guest_path", "host_path"],
        ),
        mcp_tool(
            "sandbox_remove",
            "Stop and remove a sandbox, releasing its VMM process and RAM.",
            json!({ "sandbox_id": s(), "force": b() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "checkpoint_create",
            "Capture a named warm baseline checkpoint (C0) from a READY sandbox.",
            json!({ "sandbox_id": s(), "name": s(), "labels": smap() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "checkpoint_list",
            "List stored checkpoints, optionally filtered by sandbox, labels, direct parent, or ancestor subtree.",
            json!({
                "sandbox_id": s(),
                "parent_checkpoint_id": s(),
                "ancestor_checkpoint_id": s(),
                "labels": smap(),
                "tree": b(),
            }),
            &[],
        ),
        mcp_tool(
            "checkpoint_remove",
            "Remove a stored checkpoint (or recursively remove an entire unreferenced subtree).",
            json!({ "checkpoint_id": s(), "force": b(), "recursive": b() }),
            &["checkpoint_id"],
        ),
        mcp_tool(
            "sandbox_fork",
            "Fork a new isolated sandbox from a warm baseline checkpoint (C0).",
            json!({
                "checkpoint_id": s(),
                "name": s(),
                "labels": smap(),
                "prewarm_hot_pages": b(),
                "network": network_schema(),
                "workspace": workspace_schema(),
                "disk": disk_schema(),
            }),
            &["checkpoint_id"],
        ),
        mcp_tool(
            "sandbox_rollback",
            "Roll back a forked sandbox in place to its parent warm baseline checkpoint.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_update_network",
            "Hot-update network egress allowlist, TLS/MITM policy, secret placeholders, or disable networking on a running sandbox.",
            json!({ "sandbox_id": s(), "network": network_schema() }),
            &["sandbox_id", "network"],
        ),
        mcp_tool(
            "sandbox_reload_secrets",
            "Hot-reload host-side secret values in place or replace secret placeholder bindings for a running networked sandbox.",
            json!({
                "sandbox_id": s(),
                "secrets": { "type": "array", "items": secret_placeholder_schema() },
            }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "workspace_snapshot",
            "Snapshot a host directory or Git worktree into a host-side CAS workspace branch.",
            json!({
                "host_path": s(),
                "branch": s(),
                "message": s(),
                "author": s(),
                "git_repo": b(),
            }),
            &["host_path", "branch"],
        ),
        mcp_tool(
            "workspace_branches",
            "List branches stored in the host-side CAS workspace store.",
            json!({}),
            &[],
        ),
        mcp_tool(
            "workspace_fork",
            "Zero-copy fork an existing CAS workspace branch.",
            json!({ "source_branch": s(), "new_branch": s() }),
            &["source_branch", "new_branch"],
        ),
        mcp_tool(
            "workspace_remove",
            "Delete a CAS workspace branch reference.",
            json!({ "branch": s() }),
            &["branch"],
        ),
        mcp_tool(
            "workspace_diff",
            "Compute structured diff and bounded unified patch between two workspace refs.",
            json!({
                "base_ref": s(),
                "target_ref": s(),
                "include_patch": b(),
                "context_lines": int_min(0),
                "max_output_bytes": int_min(0),
            }),
            &["base_ref", "target_ref"],
        ),
        mcp_tool(
            "workspace_push",
            "Incrementally sync a CAS workspace branch into a READY sandbox.",
            json!({
                "sandbox_id": s(),
                "branch": s(),
                "guest_path": s(),
                "full_sync": b(),
            }),
            &["sandbox_id", "branch"],
        ),
        mcp_tool(
            "workspace_pull",
            "Pull a workspace directory from a READY sandbox and commit it to a CAS branch.",
            json!({
                "sandbox_id": s(),
                "branch": s(),
                "guest_path": s(),
                "message": s(),
                "author": s(),
            }),
            &["sandbox_id", "branch"],
        ),
        mcp_tool(
            "workspace_merge_back",
            "Drift-checked merge-back from a CAS workspace branch to a host directory or Git repo.",
            json!({
                "base_ref": s(),
                "target_ref": s(),
                "host_dir": s(),
                "dry_run": b(),
                "drift_policy": {
                    "type": "string",
                    "enum": ["fail_on_conflict", "fail_on_any_drift", "force_overwrite"],
                },
                "git_mode": {
                    "type": "string",
                    "enum": ["none", "working_tree", "new_branch"],
                },
                "git_branch": s(),
                "git_base_rev": s(),
                "git_allow_dirty": b(),
                "commit_message": s(),
                "author_name": s(),
                "author_email": s(),
                "max_output_bytes": int_min(0),
            }),
            &["target_ref", "host_dir"],
        ),
        mcp_tool(
            "pumice_disk_create",
            "Create a new sparse CoW persistent workspace disk (`pumice-disk`).",
            json!({ "id": s(), "size_bytes": int_min(1), "label": s() }),
            &["id", "size_bytes"],
        ),
        mcp_tool(
            "pumice_disk_get",
            "Inspect metadata and snapshots for a persistent CoW disk.",
            json!({ "disk_id": s() }),
            &["disk_id"],
        ),
        mcp_tool(
            "pumice_disk_list",
            "List all managed persistent CoW disks.",
            json!({}),
            &[],
        ),
        mcp_tool(
            "pumice_disk_delete",
            "Delete an unattached persistent CoW disk and all of its snapshots.",
            json!({ "disk_id": s() }),
            &["disk_id"],
        ),
        mcp_tool(
            "pumice_disk_snapshot",
            "Capture a CoW snapshot (FICLONE reflink or sparse-copy fallback) of a persistent disk.",
            json!({ "disk_id": s(), "snapshot_id": s() }),
            &["disk_id", "snapshot_id"],
        ),
        mcp_tool(
            "pumice_disk_clone",
            "Clone a persistent disk (optionally from a named snapshot) into a new persistent disk.",
            json!({ "source_disk_id": s(), "new_disk_id": s(), "source_snapshot_id": s() }),
            &["source_disk_id", "new_disk_id"],
        ),
        mcp_tool(
            "pumice_disk_rollback",
            "Roll back a persistent disk in place to one of its snapshots.",
            json!({ "disk_id": s(), "snapshot_id": s() }),
            &["disk_id", "snapshot_id"],
        ),
        mcp_tool(
            "pumice_image_list",
            "List locally imported offline images and their multi-image CAS deduplication stats.",
            json!({ "images_dir": s() }),
            &[],
        ),
        mcp_tool(
            "pumice_image_inspect",
            "Inspect metadata, digests, and CAS deduplication summary for an imported offline image.",
            json!({ "name": s(), "images_dir": s() }),
            &["name"],
        ),
        mcp_tool(
            "pumice_image_rm",
            "Remove a locally imported image directory and its CAS manifest while keeping shared blobs intact.",
            json!({ "name": s(), "images_dir": s() }),
            &["name"],
        ),
        mcp_tool(
            "pumice_image_gc",
            "Reclaim unreferenced 4 KiB chunk blobs from the host multi-image CAS store.",
            json!({ "images_dir": s() }),
            &[],
        ),
        mcp_tool(
            "pumice_pty_session_list",
            "List named persistent PTY sessions inside a sandbox.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "pumice_pty_session_close",
            "Close (terminate and remove) a named persistent PTY session inside a sandbox.",
            json!({ "sandbox_id": s(), "session_id": s(), "signal": int_min(0) }),
            &["sandbox_id", "session_id"],
        ),
    ])
}

/// Return the slim 7-tool policy-safe MCP tool definitions (`--profile agent`).
#[must_use]
pub fn agent_tool_definitions() -> Value {
    let s = || json!({ "type": "string" });
    let b = || json!({ "type": "boolean" });
    let smap = || json!({ "type": "object", "additionalProperties": { "type": "string" } });
    let int_min = |min: u64| json!({ "type": "integer", "minimum": min });
    Value::Array(vec![
        mcp_tool(
            "sandbox_exec",
            "Execute a command inside a microVM sandbox with bounded output capture.",
            json!({
                "sandbox_id": s(),
                "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "cwd": s(),
                "env": smap(),
                "timeout_ms": int_min(1),
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": HARD_MAX_AGENT_EXEC_OUTPUT_BYTES,
                },
            }),
            &["sandbox_id", "argv"],
        ),
        mcp_tool(
            "sandbox_read_file",
            "Read a file inside a sandbox without referencing host filesystem paths.",
            json!({
                "sandbox_id": s(),
                "path": s(),
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": HARD_MAX_AGENT_READ_FILE_BYTES,
                },
            }),
            &["sandbox_id", "path"],
        ),
        mcp_tool(
            "sandbox_write_file",
            "Write UTF-8 text content to a file inside a sandbox without referencing host filesystem paths.",
            json!({
                "sandbox_id": s(),
                "path": s(),
                "content": s(),
            }),
            &["sandbox_id", "path", "content"],
        ),
        mcp_tool(
            "sandbox_checkpoint",
            "Capture a snapshot checkpoint of a READY sandbox.",
            json!({ "sandbox_id": s(), "name": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_rollback",
            "Roll a forked sandbox back in-place to its parent checkpoint.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_fork",
            "Fork a new sandbox from an existing checkpoint.",
            json!({ "checkpoint_id": s(), "name": s() }),
            &["checkpoint_id"],
        ),
        mcp_tool(
            "workspace_diff",
            "Compute a read-only diff (and optional unified patch) between two CAS workspace branches.",
            json!({
                "base_branch": s(),
                "target_branch": s(),
                "include_patch": b(),
            }),
            &["base_branch", "target_branch"],
        ),
    ])
}

/// Dispatch a single MCP `tools/call` invocation to `pumiced` (or local image store).
pub async fn dispatch_tool_call(
    socket_path: &Path,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
    if matches!(
        name,
        "pumice_image_list" | "pumice_image_inspect" | "pumice_image_rm" | "pumice_image_gc"
    ) {
        return dispatch_image_tool(name, args).await;
    }

    if name == "sandbox_update_network" {
        let req = parse_update_sandbox_network_request(&args)?;
        let mut client = connect_uds(socket_path).await?;
        let resp = client
            .update_sandbox_network(req)
            .await
            .context("UpdateSandboxNetwork RPC failed")?
            .into_inner();
        return Ok(json!({
            "sandbox": resp.sandbox.as_ref().map(SandboxView::from),
            "network": resp.network.as_ref().map(SandboxNetworkView::from),
        }));
    }

    if name == "sandbox_reload_secrets" {
        let req = parse_reload_secrets_request(&args)?;
        let mut client = connect_uds(socket_path).await?;
        let resp = client
            .reload_secrets(req)
            .await
            .context("ReloadSecrets RPC failed")?
            .into_inner();
        return Ok(json!({
            "sandbox": resp.sandbox.as_ref().map(SandboxView::from),
            "network": resp.network.as_ref().map(SandboxNetworkView::from),
            "reloaded_secret_names": resp.reloaded_secret_names,
        }));
    }

    let mut client = connect_uds(socket_path).await?;

    match name {
        "sandbox_capabilities" => {
            let resp = client
                .get_capabilities(GetCapabilitiesRequest {})
                .await
                .context("GetCapabilities RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CapabilitiesView::from(&resp))?)
        }
        "sandbox_create" => {
            let env = opt_string_map(&args, "env")?;
            let network = parse_network_config(&args, Some(&env))?;
            let workspace = parse_workspace_config(&args)?;
            let disk = parse_disk_config(&args)?;
            let resp = client
                .create_sandbox(CreateSandboxRequest {
                    name: opt_string(&args, "name").unwrap_or_default(),
                    vcpu_count: opt_u32(&args, "vcpus")?.unwrap_or(0),
                    mem_size_mib: opt_u32(&args, "mem_mib")?.unwrap_or(0),
                    env,
                    labels: opt_string_map(&args, "labels")?,
                    assets_dir: opt_string(&args, "assets_dir").unwrap_or_default(),
                    boot_timeout_ms: opt_u64(&args, "boot_timeout_ms")?.unwrap_or(0),
                    network,
                    workspace,
                    disk,
                })
                .await
                .context("CreateSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateSandboxView::from(&resp))?)
        }
        "sandbox_list" => {
            let resp = client
                .list_sandboxes(ListSandboxesRequest {
                    states: Vec::new(),
                    label_selector: opt_string_map(&args, "labels")?,
                    parent_checkpoint_id: opt_string(&args, "parent_checkpoint_id")
                        .unwrap_or_default(),
                })
                .await
                .context("ListSandboxes RPC failed")?
                .into_inner();
            let views: Vec<SandboxView> = resp.sandboxes.iter().map(SandboxView::from).collect();
            Ok(json!({ "sandboxes": views }))
        }
        "sandbox_get" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .get_sandbox(GetSandboxRequest { sandbox_id })
                .await
                .context("GetSandbox RPC failed")?
                .into_inner();
            let sb = resp
                .sandbox
                .context("daemon returned empty GetSandboxResponse")?;
            Ok(serde_json::to_value(SandboxView::from(&sb))?)
        }
        "sandbox_run" => {
            run_tool_sandbox_run(&mut client, args, default_max_output_bytes, cancel_rx).await
        }
        "sandbox_copy_to" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let host_path = PathBuf::from(req_string(&args, "host_path")?);
            let guest_path = req_string(&args, "guest_path")?;
            let resp = copy_to_sandbox(&mut client, &sandbox_id, &host_path, &guest_path).await?;
            Ok(serde_json::to_value(CopyView::from_upload(
                &sandbox_id,
                &guest_path,
                &host_path.display().to_string(),
                &resp,
            ))?)
        }
        "sandbox_copy_from" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let guest_path = req_string(&args, "guest_path")?;
            let host_path = PathBuf::from(req_string(&args, "host_path")?);
            let limits = ExtractLimits {
                max_bytes: opt_u64(&args, "max_bytes")?.unwrap_or(DEFAULT_MAX_COPY_BYTES),
                max_files: opt_u32(&args, "max_files")?.unwrap_or(DEFAULT_MAX_COPY_FILES),
            };
            let res = copy_from_sandbox(&mut client, &sandbox_id, &guest_path, &host_path, limits)
                .await?;
            Ok(serde_json::to_value(CopyView::from_download(
                &sandbox_id,
                &guest_path,
                &res,
            ))?)
        }
        "sandbox_remove" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let resp = client
                .remove_sandbox(RemoveSandboxRequest { sandbox_id, force })
                .await
                .context("RemoveSandbox RPC failed")?
                .into_inner();
            Ok(json!({ "sandbox_id": resp.sandbox_id, "removed": true }))
        }
        "checkpoint_create" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .create_checkpoint(CreateCheckpointRequest {
                    sandbox_id,
                    name: opt_string(&args, "name").unwrap_or_default(),
                    labels: opt_string_map(&args, "labels")?,
                })
                .await
                .context("CreateCheckpoint RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateCheckpointView::from(&resp))?)
        }
        "checkpoint_list" => {
            let filter_sb = opt_string(&args, "sandbox_id");
            let include_tree = args.get("tree").and_then(Value::as_bool).unwrap_or(false);
            let mut resp = client
                .list_checkpoints(ListCheckpointsRequest {
                    label_selector: opt_string_map(&args, "labels")?,
                    parent_checkpoint_id: opt_string(&args, "parent_checkpoint_id")
                        .unwrap_or_default(),
                    ancestor_checkpoint_id: opt_string(&args, "ancestor_checkpoint_id")
                        .unwrap_or_default(),
                })
                .await
                .context("ListCheckpoints RPC failed")?
                .into_inner();
            if let Some(ref sb) = filter_sb {
                resp.checkpoints.retain(|cp| cp.source_sandbox_id == *sb);
            }
            let views: Vec<CheckpointView> =
                resp.checkpoints.iter().map(CheckpointView::from).collect();
            if include_tree {
                let tree = build_checkpoint_tree_json(&resp.checkpoints);
                Ok(json!({ "checkpoints": views, "tree": tree }))
            } else {
                Ok(json!({ "checkpoints": views }))
            }
        }
        "checkpoint_remove" => {
            let checkpoint_id = req_string(&args, "checkpoint_id")?;
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let recursive = args
                .get("recursive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resp = client
                .remove_checkpoint(RemoveCheckpointRequest {
                    checkpoint_id,
                    force,
                    recursive,
                })
                .await
                .context("RemoveCheckpoint RPC failed")?
                .into_inner();
            let removed_ids = if resp.removed_checkpoint_ids.is_empty() {
                vec![resp.checkpoint_id.clone()]
            } else {
                resp.removed_checkpoint_ids
            };
            Ok(json!({
                "checkpoint_id": resp.checkpoint_id,
                "removed": true,
                "removed_checkpoint_ids": removed_ids,
            }))
        }
        "sandbox_fork" => {
            let checkpoint_id = req_string(&args, "checkpoint_id")?;
            let prewarm = args
                .get("prewarm_hot_pages")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let network = parse_network_config(&args, None)?;
            let workspace = parse_workspace_config(&args)?;
            let disk = parse_disk_config(&args)?;
            let resp = client
                .fork_sandbox(ForkSandboxRequest {
                    checkpoint_id,
                    name: opt_string(&args, "name").unwrap_or_default(),
                    labels: opt_string_map(&args, "labels")?,
                    prewarm_hot_pages: prewarm,
                    network,
                    workspace,
                    disk,
                })
                .await
                .context("ForkSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(ForkSandboxView::from(&resp))?)
        }
        "sandbox_rollback" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .rollback_sandbox(RollbackSandboxRequest { sandbox_id })
                .await
                .context("RollbackSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(RollbackSandboxView::from(&resp))?)
        }
        "workspace_snapshot"
        | "workspace_branches"
        | "workspace_fork"
        | "workspace_remove"
        | "workspace_diff"
        | "workspace_push"
        | "workspace_pull"
        | "workspace_merge_back" => {
            dispatch_workspace_tool(&mut client, name, args, default_max_output_bytes).await
        }
        "pumice_disk_create"
        | "pumice_disk_get"
        | "pumice_disk_list"
        | "pumice_disk_delete"
        | "pumice_disk_snapshot"
        | "pumice_disk_clone"
        | "pumice_disk_rollback" => dispatch_disk_tool(&mut client, name, args).await,
        "pumice_pty_session_list" | "pumice_pty_session_close" => {
            dispatch_pty_tool(&mut client, name, args).await
        }
        other => bail!("unknown MCP tool: {other}"),
    }
}

/// Dispatch a single agent-profile MCP `tools/call` invocation (strictly 7 policy-safe tools).
///
/// # Errors
/// Returns an error if `name` is outside the 7-tool agent allowlist, arguments are invalid, or
/// the daemon RPC fails.
pub async fn dispatch_agent_tool_call(
    socket_path: &Path,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
    if !is_agent_tool(name) {
        bail!("unknown or disallowed tool for agent profile: {name}");
    }

    let mut client = connect_uds(socket_path).await?;

    match name {
        "sandbox_exec" => {
            validate_object_args(
                &args,
                &[
                    "sandbox_id",
                    "argv",
                    "cwd",
                    "env",
                    "timeout_ms",
                    "max_output_bytes",
                ],
            )?;
            let mut capped_args = args;
            if let Some(raw_max) = opt_u64(&capped_args, "max_output_bytes")? {
                if raw_max == 0 {
                    bail!("`max_output_bytes` must be >= 1");
                }
                let clamped = usize::try_from(raw_max)
                    .unwrap_or(HARD_MAX_AGENT_EXEC_OUTPUT_BYTES)
                    .min(HARD_MAX_AGENT_EXEC_OUTPUT_BYTES);
                if let Some(obj) = capped_args.as_object_mut() {
                    obj.insert("max_output_bytes".to_owned(), json!(clamped));
                }
            }
            let effective_default = default_max_output_bytes.min(HARD_MAX_AGENT_EXEC_OUTPUT_BYTES);
            run_tool_sandbox_run(&mut client, capped_args, effective_default, cancel_rx).await
        }
        "sandbox_read_file" => run_agent_sandbox_read_file(&mut client, &args).await,
        "sandbox_write_file" => run_agent_sandbox_write_file(&mut client, &args).await,
        "sandbox_checkpoint" => {
            validate_object_args(&args, &["sandbox_id", "name"])?;
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let name = opt_string_strict(&args, "name")?.unwrap_or_default();
            let resp = client
                .create_checkpoint(CreateCheckpointRequest {
                    sandbox_id,
                    name,
                    labels: HashMap::new(),
                })
                .await
                .context("CreateCheckpoint RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateCheckpointView::from(&resp))?)
        }
        "sandbox_rollback" => {
            validate_object_args(&args, &["sandbox_id"])?;
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .rollback_sandbox(RollbackSandboxRequest { sandbox_id })
                .await
                .context("RollbackSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(RollbackSandboxView::from(&resp))?)
        }
        "sandbox_fork" => {
            validate_object_args(&args, &["checkpoint_id", "name"])?;
            let checkpoint_id = req_string(&args, "checkpoint_id")?;
            let name = opt_string_strict(&args, "name")?.unwrap_or_default();
            let resp = client
                .fork_sandbox(ForkSandboxRequest {
                    checkpoint_id,
                    name,
                    ..Default::default()
                })
                .await
                .context("ForkSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(ForkSandboxView::from(&resp))?)
        }
        "workspace_diff" => {
            validate_object_args(&args, &["base_branch", "target_branch", "include_patch"])?;
            let base_ref = req_string(&args, "base_branch")?;
            let target_ref = req_string(&args, "target_branch")?;
            let include_patch = opt_bool(&args, "include_patch", false)?;
            let resp = client
                .diff_workspace(DiffWorkspaceRequest {
                    base_ref,
                    target_ref,
                    include_patch,
                    context_lines: 0,
                })
                .await
                .context("DiffWorkspace RPC failed")?
                .into_inner();
            let entries_total = resp.entries.len();
            let (entries, entries_truncated) =
                bound_diff_entries(&resp.entries, default_max_output_bytes);
            let (unified_patch, patch_total_bytes, patch_truncated) =
                bound_text(&resp.unified_patch, default_max_output_bytes);
            Ok(json!({
                "base_tree": resp.base_tree,
                "target_tree": resp.target_tree,
                "entries": entries,
                "entries_total": entries_total,
                "entries_truncated": entries_truncated,
                "stats": resp.stats.as_ref().map(WorkspaceDiffStatsView::from),
                "unified_patch": unified_patch,
                "patch_total_bytes": patch_total_bytes,
                "patch_truncated": patch_truncated,
                "truncated": entries_truncated || patch_truncated,
            }))
        }
        other => bail!("unknown or disallowed tool for agent profile: {other}"),
    }
}

async fn run_agent_sandbox_read_file(
    client: &mut crate::client::RpcClient,
    args: &Value,
) -> Result<Value> {
    validate_object_args(args, &["sandbox_id", "path", "max_bytes"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    let path = req_string(args, "path")?;
    validate_agent_guest_path(&path)?;
    let max_bytes = match opt_u64(args, "max_bytes")? {
        Some(0) => bail!("`max_bytes` must be >= 1"),
        Some(n) => n.min(HARD_MAX_AGENT_READ_FILE_BYTES),
        None => DEFAULT_AGENT_READ_FILE_BYTES,
    };

    let mut stream = client
        .copy_from_sandbox(CopyFromSandboxRequest {
            sandbox_id,
            guest_path: path.clone(),
            format: CopyFormat::SingleFile as i32,
            max_bytes,
            max_files: 1,
        })
        .await
        .context("CopyFromSandbox RPC failed")?
        .into_inner();

    let mut header = None;
    let mut data = Vec::new();
    let mut received_bytes: u64 = 0;

    while let Some(msg) = stream
        .next()
        .await
        .transpose()
        .context("CopyFromSandbox stream error")?
    {
        match msg.payload {
            Some(copy_from_sandbox_response::Payload::Header(h)) => {
                if header.is_some() {
                    bail!("protocol error: duplicate CopyFromSandbox header");
                }
                header = Some(h);
            }
            Some(copy_from_sandbox_response::Payload::Chunk(chunk)) => {
                if header.is_none() {
                    bail!("protocol error: received CopyFromSandbox chunk before header");
                }
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                received_bytes = received_bytes.saturating_add(chunk_len);
                if received_bytes > max_bytes {
                    bail!("file exceeded max_bytes limit ({max_bytes})");
                }
                data.extend_from_slice(&chunk);
            }
            Some(copy_from_sandbox_response::Payload::Trailer(_)) | None => {}
        }
    }

    let hdr = header.context("protocol error: CopyFromSandbox stream ended without header")?;
    let format = CopyFormat::try_from(hdr.format).unwrap_or(CopyFormat::Unspecified);
    if format != CopyFormat::SingleFile {
        bail!("guest path `{path}` is not a regular file");
    }

    let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let (encoding, content) = match String::from_utf8(data) {
        Ok(text) => ("utf-8", text),
        Err(err) => (
            "base64",
            base64::engine::general_purpose::STANDARD.encode(err.as_bytes()),
        ),
    };

    Ok(json!({
        "path": path,
        "size_bytes": size_bytes,
        "mode": hdr.mode,
        "encoding": encoding,
        "content": content,
    }))
}

async fn run_agent_sandbox_write_file(
    client: &mut crate::client::RpcClient,
    args: &Value,
) -> Result<Value> {
    validate_object_args(args, &["sandbox_id", "path", "content"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    let path = req_string(args, "path")?;
    validate_agent_guest_path(&path)?;
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required string argument `content`"))?;

    let raw = content.as_bytes().to_vec();
    let total_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    if total_bytes > DEFAULT_MAX_COPY_BYTES {
        bail!("`content` size {total_bytes} exceeds {DEFAULT_MAX_COPY_BYTES} byte limit");
    }
    let sha256 = hex_lower(&Sha256::digest(&raw));

    let header = CopyToSandboxHeader {
        sandbox_id,
        guest_path: path.clone(),
        format: CopyFormat::SingleFile as i32,
        mode: 0o644,
        total_bytes,
    };

    let (tx, rx) = mpsc::channel::<CopyToSandboxRequest>(16);
    let send_task = tokio::spawn(async move {
        if tx
            .send(CopyToSandboxRequest {
                payload: Some(copy_to_sandbox_request::Payload::Header(header)),
            })
            .await
            .is_err()
        {
            return;
        }
        for chunk in raw.chunks(COPY_CHUNK_BYTES.max(1)) {
            if tx
                .send(CopyToSandboxRequest {
                    payload: Some(copy_to_sandbox_request::Payload::Chunk(chunk.to_vec())),
                })
                .await
                .is_err()
            {
                return;
            }
        }
    });

    let resp = client
        .copy_to_sandbox(ReceiverStream::new(rx))
        .await
        .context("CopyToSandbox RPC failed")?
        .into_inner();
    let _ = send_task.await;

    Ok(json!({
        "path": path,
        "bytes_written": total_bytes.max(resp.bytes_transferred),
        "sha256": sha256,
    }))
}

fn validate_agent_guest_path(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') {
        bail!("guest `path` must be non-empty and must not contain NUL bytes");
    }
    if !path.starts_with('/') {
        bail!("guest `path` `{path}` must be an absolute path starting with '/'");
    }
    if path.split('/').any(|seg| seg == "..") {
        bail!("guest `path` `{path}` must not contain '..' traversal segments");
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

async fn run_tool_sandbox_run(
    client: &mut crate::client::RpcClient,
    args: Value,
    default_max_output_bytes: usize,
    mut cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
    let sandbox_id = req_string(&args, "sandbox_id")?;
    let argv = req_string_vec(&args, "argv")?;
    if argv.is_empty() {
        bail!("`argv` must contain at least one element");
    }

    let timeout_ms = match opt_u64(&args, "timeout_ms")? {
        Some(0) => bail!("`timeout_ms` must be >= 1"),
        Some(v) => v.min(MAX_MCP_TIMEOUT_MS),
        None => DEFAULT_MCP_TIMEOUT_MS,
    };
    let max_output_bytes = match opt_u64(&args, "max_output_bytes")? {
        Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
        None => default_max_output_bytes,
    };

    let req = RunCommandRequest {
        sandbox_id,
        argv,
        env: opt_string_map(&args, "env")?,
        cwd: opt_string_strict(&args, "cwd")?.unwrap_or_default(),
        timeout_ms,
        pty: None,
    };

    let mut stream = client
        .run_command(req)
        .await
        .context("RunCommand RPC failed")?
        .into_inner();

    let mut stdout_cap = BoundedCapture::new(max_output_bytes);
    let mut stderr_cap = BoundedCapture::new(max_output_bytes);
    let mut final_exit: Option<CommandExit> = None;

    // Client-side deadline guarantees timeout propagation even if the remote stream stalls.
    let deadline = tokio::time::sleep(Duration::from_millis(timeout_ms));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                // Dropping `stream` cancels the HTTP/2 gRPC stream so `pumiced` sends ExecCancel.
                drop(stream);
                final_exit = Some(CommandExit {
                    exit_code: 130,
                    signal: libc::SIGINT,
                    status: CommandExitStatus::Cancelled as i32,
                    duration_ms: 0,
                    error_message: "cancelled by MCP client".to_string(),
                });
                break;
            }
            () = &mut deadline => {
                drop(stream);
                final_exit = Some(CommandExit {
                    exit_code: 124,
                    signal: libc::SIGKILL,
                    status: CommandExitStatus::TimedOut as i32,
                    duration_ms: timeout_ms,
                    error_message: format!("command timed out after {timeout_ms} ms"),
                });
                break;
            }
            item = stream.next() => {
                match item {
                    Some(Ok(ev)) => match ev.event {
                        Some(run_command_event::Event::Stdout(b)) => stdout_cap.push(&b),
                        Some(run_command_event::Event::Stderr(b)) => stderr_cap.push(&b),
                        Some(run_command_event::Event::Exit(e)) => {
                            final_exit = Some(e);
                            break;
                        }
                        None => {}
                    },
                    Some(Err(status)) => {
                        return Err(anyhow!("RunCommand stream error: {status}"));
                    }
                    None => break,
                }
            }
        }
    }

    let exit = final_exit.context("RunCommand stream closed without CommandExit event")?;
    let stdout_truncated = stdout_cap.is_truncated();
    let stderr_truncated = stderr_cap.is_truncated();
    let stdout_total_bytes = stdout_cap.total_bytes();
    let stderr_total_bytes = stderr_cap.total_bytes();

    Ok(json!({
        "exit_code": exit.exit_code,
        "signal": exit.signal,
        "status": exit_status_name(exit.status),
        "duration_ms": exit.duration_ms,
        "error_message": exit.error_message,
        "stdout": stdout_cap.into_string_lossy(),
        "stdout_total_bytes": stdout_total_bytes,
        "stdout_truncated": stdout_truncated,
        "stderr": stderr_cap.into_string_lossy(),
        "stderr_total_bytes": stderr_total_bytes,
        "stderr_truncated": stderr_truncated,
        "truncated": stdout_truncated || stderr_truncated
    }))
}

fn req_string(args: &Value, field: &str) -> Result<String> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("missing required string argument `{field}`"))
}

fn opt_string(args: &Value, field: &str) -> Option<String> {
    args.get(field).and_then(Value::as_str).map(str::to_string)
}

fn opt_string_strict(args: &Value, field: &str) -> Result<Option<String>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("argument `{field}` must be a string"),
    }
}

fn opt_bool(args: &Value, field: &str, default: bool) -> Result<bool> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => bail!("argument `{field}` must be a boolean"),
    }
}

fn req_string_vec(args: &Value, field: &str) -> Result<Vec<String>> {
    let arr = args
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing required array argument `{field}`"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| anyhow!("all entries in `{field}` must be strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_u32(args: &Value, field: &str) -> Result<Option<u32>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let raw = v
                .as_u64()
                .ok_or_else(|| anyhow!("argument `{field}` must be a non-negative integer"))?;
            let val = u32::try_from(raw)
                .map_err(|_| anyhow!("argument `{field}` out of u32 range: {raw}"))?;
            Ok(Some(val))
        }
    }
}

fn opt_u64(args: &Value, field: &str) -> Result<Option<u64>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let raw = v
                .as_u64()
                .ok_or_else(|| anyhow!("argument `{field}` must be a non-negative integer"))?;
            Ok(Some(raw))
        }
    }
}

fn opt_string_map(args: &Value, field: &str) -> Result<HashMap<String, String>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(HashMap::new()),
        Some(Value::Object(map)) => {
            let mut out = HashMap::with_capacity(map.len());
            for (k, v) in map {
                let s = v
                    .as_str()
                    .ok_or_else(|| anyhow!("map `{field}` value for `{k}` must be a string"))?;
                out.insert(k.clone(), s.to_string());
            }
            Ok(out)
        }
        Some(_) => bail!("argument `{field}` must be an object"),
    }
}

fn secret_placeholder_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "allowed_hosts": { "type": "array", "items": { "type": "string" } },
            "host_env_var": { "type": "string" },
            "host_file_path": { "type": "string" },
            "placeholder": { "type": "string" },
            "inject_query": { "type": "boolean" },
            "inject_body": { "type": "boolean" }
        },
        "required": ["name", "allowed_hosts"],
        "additionalProperties": false
    })
}

fn network_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean" },
            "allowed_hosts": { "type": "array", "items": { "type": "string" } },
            "deny_connect": { "type": "boolean" },
            "upstream_tls_mode": {
                "type": "string",
                "enum": ["none", "all", "matched"]
            },
            "upstream_tls_hosts": { "type": "array", "items": { "type": "string" } },
            "enable_mitm": { "type": "boolean" },
            "mitm_hosts": { "type": "array", "items": { "type": "string" } },
            "mitm_ca_guest_path": { "type": "string" },
            "secrets": {
                "type": "array",
                "items": secret_placeholder_schema()
            }
        },
        "additionalProperties": false
    })
}

fn workspace_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "branch": { "type": "string" },
            "host_repo_path": { "type": "string" },
            "mount_path": { "type": "string" },
            "read_only_anchor": { "type": "boolean" },
            "git_repo": { "type": "boolean" }
        },
        "additionalProperties": false
    })
}

fn disk_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "disk_id": { "type": "string" },
            "mount_path": { "type": "string" },
            "read_only": { "type": "boolean" }
        },
        "required": ["disk_id"],
        "additionalProperties": false
    })
}

fn parse_secrets_list(
    raw_secrets: &Value,
    caller_env: Option<&HashMap<String, String>>,
) -> Result<Vec<SecretPlaceholderConfig>> {
    let arr = raw_secrets
        .as_array()
        .ok_or_else(|| anyhow!("`secrets` must be an array"))?;
    let mut secrets = Vec::with_capacity(arr.len());
    let mut seen_names = HashSet::with_capacity(arr.len());
    for item in arr {
        if !item.is_object() {
            bail!("each entry in `secrets` must be an object");
        }
        validate_object_args(
            item,
            &[
                "name",
                "allowed_hosts",
                "host_env_var",
                "host_file_path",
                "placeholder",
                "inject_query",
                "inject_body",
            ],
        )?;
        let name = req_string(item, "name")?;
        if name.trim().is_empty() {
            bail!("secret placeholder `name` must not be empty");
        }
        if matches!(
            name.to_ascii_uppercase().as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY"
        ) {
            bail!("secret placeholder `{name}` conflicts with reserved proxy env var");
        }
        if !seen_names.insert(name.clone()) {
            bail!("duplicate secret placeholder `{name}`");
        }
        if caller_env.is_some_and(|env| env.contains_key(&name)) {
            bail!(
                "env var `{name}` conflicts with declared secret placeholder `{name}`; remove it \
                 from env"
            );
        }
        let secret_hosts = req_string_vec(item, "allowed_hosts")?;
        if secret_hosts.is_empty() || secret_hosts.iter().any(|h| h.trim().is_empty()) {
            bail!("secret `{name}` must declare at least one non-empty `allowed_hosts` entry");
        }
        let host_env_var = opt_string_strict(item, "host_env_var")?.unwrap_or_default();
        let raw_file = opt_string_strict(item, "host_file_path")?.unwrap_or_default();
        let has_env = !host_env_var.trim().is_empty();
        let has_file = !raw_file.trim().is_empty();
        if (!host_env_var.is_empty() && !has_env) || (!raw_file.is_empty() && !has_file) {
            bail!("secret `{name}` `host_env_var` / `host_file_path` must not be whitespace");
        }
        if has_env == has_file {
            bail!("secret `{name}` must specify exactly one of `host_env_var` or `host_file_path`");
        }
        let host_file_path = if !has_file {
            String::new()
        } else {
            resolve_host_path_string(Path::new(&raw_file))?
        };
        let placeholder = opt_string_strict(item, "placeholder")?.unwrap_or_default();
        if !placeholder.is_empty() && placeholder.trim().is_empty() {
            bail!("secret `{name}` `placeholder` must not be whitespace-only");
        }
        let inject_query = opt_bool(item, "inject_query", false)?;
        let inject_body = opt_bool(item, "inject_body", false)?;
        secrets.push(SecretPlaceholderConfig {
            name,
            allowed_hosts: secret_hosts,
            host_env_var,
            host_file_path,
            placeholder,
            inject_query,
            inject_body,
        });
    }
    Ok(secrets)
}

fn parse_network_config_object(
    obj: &Value,
    caller_env: Option<&HashMap<String, String>>,
) -> Result<NetworkConfig> {
    if !obj.is_object() {
        bail!("argument `network` must be an object");
    }
    validate_object_args(
        obj,
        &[
            "enabled",
            "allowed_hosts",
            "deny_connect",
            "upstream_tls_mode",
            "upstream_tls_hosts",
            "enable_mitm",
            "mitm_hosts",
            "mitm_ca_guest_path",
            "secrets",
        ],
    )?;

    let enabled = opt_bool(obj, "enabled", true)?;
    let allowed_hosts = match obj.get("allowed_hosts") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            let hosts = req_string_vec(obj, "allowed_hosts")?;
            if hosts.iter().any(|h| h.trim().is_empty()) {
                bail!("`network.allowed_hosts` must not contain empty entries");
            }
            hosts
        }
    };
    let deny_connect = opt_bool(obj, "deny_connect", false)?;
    let upstream_tls_mode = match obj.get("upstream_tls_mode") {
        None | Some(Value::Null) => ProxyUpstreamTlsMode::Unspecified,
        Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "unspecified" => ProxyUpstreamTlsMode::Unspecified,
            "all" | "all_allowlisted" => ProxyUpstreamTlsMode::AllAllowlisted,
            "matched" | "matched_hosts" => ProxyUpstreamTlsMode::MatchedHosts,
            other => bail!(
                "invalid `network.upstream_tls_mode` '{other}' (expected 'none', 'all', or \
                 'matched')"
            ),
        },
        Some(_) => bail!("`network.upstream_tls_mode` must be a string"),
    };
    let upstream_tls_hosts = match obj.get("upstream_tls_hosts") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            let hosts = req_string_vec(obj, "upstream_tls_hosts")?;
            if hosts.iter().any(|h| h.trim().is_empty()) {
                bail!("`network.upstream_tls_hosts` must not contain empty entries");
            }
            hosts
        }
    };
    if !upstream_tls_hosts.is_empty() && upstream_tls_mode != ProxyUpstreamTlsMode::MatchedHosts {
        bail!("`network.upstream_tls_hosts` requires `network.upstream_tls_mode` = \"matched\"");
    }
    if upstream_tls_mode == ProxyUpstreamTlsMode::MatchedHosts && upstream_tls_hosts.is_empty() {
        bail!(
            "`network.upstream_tls_mode` = \"matched\" requires non-empty `network.upstream_tls_hosts`"
        );
    }

    let enable_mitm = opt_bool(obj, "enable_mitm", false)?;
    let mitm_hosts = match obj.get("mitm_hosts") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            let hosts = req_string_vec(obj, "mitm_hosts")?;
            if hosts.iter().any(|h| h.trim().is_empty()) {
                bail!("`network.mitm_hosts` must not contain empty entries");
            }
            hosts
        }
    };
    let mitm_ca_guest_path = match obj.get("mitm_ca_guest_path") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(raw)) => {
            if raw.trim().is_empty() {
                bail!("`network.mitm_ca_guest_path` must not be empty");
            }
            raw.clone()
        }
        Some(_) => bail!("`network.mitm_ca_guest_path` must be a string"),
    };
    if !enable_mitm && !mitm_hosts.is_empty() {
        bail!("`network.mitm_hosts` requires `network.enable_mitm` = true");
    }
    if !enable_mitm && !mitm_ca_guest_path.is_empty() {
        bail!("`network.mitm_ca_guest_path` requires `network.enable_mitm` = true");
    }

    let secrets = match obj.get("secrets") {
        None | Some(Value::Null) => Vec::new(),
        Some(raw_secrets) => parse_secrets_list(raw_secrets, caller_env)?,
    };

    if !enabled
        && (!allowed_hosts.is_empty()
            || !secrets.is_empty()
            || deny_connect
            || upstream_tls_mode != ProxyUpstreamTlsMode::Unspecified
            || !upstream_tls_hosts.is_empty()
            || enable_mitm
            || !mitm_hosts.is_empty()
            || !mitm_ca_guest_path.is_empty())
    {
        bail!(
            "`network.enabled` must be true when allowed_hosts, secrets, deny_connect, TLS, or \
             MITM options are set"
        );
    }

    if !enabled {
        return Ok(NetworkConfig {
            enabled: false,
            ..Default::default()
        });
    }

    Ok(NetworkConfig {
        enabled: true,
        allowed_hosts,
        secrets,
        deny_connect,
        upstream_tls_mode: upstream_tls_mode as i32,
        upstream_tls_hosts,
        enable_mitm,
        mitm_hosts,
        mitm_ca_guest_path,
    })
}

fn parse_network_config(
    args: &Value,
    caller_env: Option<&HashMap<String, String>>,
) -> Result<Option<NetworkConfig>> {
    let Some(obj) = args.get("network") else {
        return Ok(None);
    };
    if obj.is_null() {
        return Ok(None);
    }
    let cfg = parse_network_config_object(obj, caller_env)?;
    if !cfg.enabled {
        return Ok(None);
    }
    Ok(Some(cfg))
}

fn parse_disk_config(args: &Value) -> Result<Option<PersistentDiskConfig>> {
    let Some(obj) = args.get("disk") else {
        return Ok(None);
    };
    if obj.is_null() {
        return Ok(None);
    }
    if !obj.is_object() {
        bail!("argument `disk` must be an object");
    }
    let disk_id = req_string(obj, "disk_id")?;
    let trimmed_id = disk_id.trim();
    if trimmed_id.is_empty() || trimmed_id == "." || trimmed_id == ".." || trimmed_id.contains('/')
    {
        bail!("`disk.disk_id` must be a valid non-empty disk identifier");
    }
    let mount_path = match obj.get("mount_path") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.starts_with('/') {
                bail!("`disk.mount_path` must be an absolute path starting with '/'");
            }
            trimmed.to_string()
        }
        Some(_) => bail!("`disk.mount_path` must be a string"),
    };
    let read_only = match obj.get("read_only") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("`disk.read_only` must be a boolean"),
    };
    Ok(Some(PersistentDiskConfig {
        disk_id: trimmed_id.to_string(),
        mount_path,
        read_only,
        cache_key: String::new(),
    }))
}

fn parse_workspace_config(args: &Value) -> Result<Option<WorkspaceConfig>> {
    let Some(obj) = args.get("workspace") else {
        return Ok(None);
    };
    if obj.is_null() {
        return Ok(None);
    }
    if !obj.is_object() {
        bail!("argument `workspace` must be an object");
    }
    let branch = opt_string(obj, "branch").unwrap_or_default();
    let raw_repo = opt_string(obj, "host_repo_path").unwrap_or_default();
    let has_branch = !branch.trim().is_empty();
    let has_repo = !raw_repo.trim().is_empty();
    if (!branch.is_empty() && !has_branch) || (!raw_repo.is_empty() && !has_repo) {
        bail!("`workspace.branch` and `workspace.host_repo_path` must not be whitespace");
    }
    if !has_branch && !has_repo {
        bail!("`workspace` requires at least one of `branch` or `host_repo_path`");
    }
    let host_repo_path = if !has_repo {
        String::new()
    } else {
        resolve_host_path_string(Path::new(&raw_repo))?
    };
    Ok(Some(WorkspaceConfig {
        host_repo_path,
        mount_path: opt_string(obj, "mount_path").unwrap_or_default(),
        read_only_anchor: obj
            .get("read_only_anchor")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        branch,
        git_repo: obj
            .get("git_repo")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }))
}

#[derive(Debug, Serialize)]
struct CheckpointTreeNodeView {
    checkpoint: CheckpointView,
    children: Vec<CheckpointTreeNodeView>,
}

fn build_checkpoint_tree_json(checkpoints: &[CheckpointInfo]) -> Vec<CheckpointTreeNodeView> {
    let ids: HashSet<&str> = checkpoints.iter().map(|cp| cp.id.as_str()).collect();
    let mut children: HashMap<&str, Vec<&CheckpointInfo>> = HashMap::new();
    let mut roots: Vec<&CheckpointInfo> = Vec::new();

    for cp in checkpoints {
        if !cp.parent_checkpoint_id.is_empty()
            && cp.parent_checkpoint_id != cp.id
            && ids.contains(cp.parent_checkpoint_id.as_str())
        {
            children
                .entry(cp.parent_checkpoint_id.as_str())
                .or_default()
                .push(cp);
        } else {
            roots.push(cp);
        }
    }

    let sort_nodes = |list: &mut Vec<&CheckpointInfo>| {
        list.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
    };
    sort_nodes(&mut roots);
    for kids in children.values_mut() {
        sort_nodes(kids);
    }

    fn build_node<'a>(
        cp: &'a CheckpointInfo,
        children: &HashMap<&'a str, Vec<&'a CheckpointInfo>>,
        visited: &mut HashSet<&'a str>,
    ) -> CheckpointTreeNodeView {
        let mut kids = Vec::new();
        if let Some(list) = children.get(cp.id.as_str()) {
            for kid in list {
                if visited.insert(kid.id.as_str()) {
                    kids.push(build_node(kid, children, visited));
                }
            }
        }
        CheckpointTreeNodeView {
            checkpoint: CheckpointView::from(cp),
            children: kids,
        }
    }

    let mut visited = HashSet::new();
    let mut forest = Vec::new();
    for root in roots {
        if visited.insert(root.id.as_str()) {
            forest.push(build_node(root, &children, &mut visited));
        }
    }

    let mut remaining: Vec<&CheckpointInfo> = checkpoints
        .iter()
        .filter(|cp| !visited.contains(cp.id.as_str()))
        .collect();
    sort_nodes(&mut remaining);
    for node in remaining {
        if visited.insert(node.id.as_str()) {
            forest.push(build_node(node, &children, &mut visited));
        }
    }
    forest
}

fn bound_text(text: &str, max_bytes: usize) -> (String, u64, bool) {
    let mut cap = BoundedCapture::new(max_bytes);
    cap.push(text.as_bytes());
    let total = cap.total_bytes();
    let truncated = cap.is_truncated();
    (cap.into_string_lossy(), total, truncated)
}

fn bound_serialized_entries<T, V>(raw: &[T], max_bytes: usize) -> (Vec<V>, bool)
where
    V: Serialize + for<'a> From<&'a T>,
{
    if raw.is_empty() {
        return (Vec::new(), false);
    }
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    for entry in raw {
        let view = V::from(entry);
        let approx = serde_json::to_string(&view).map_or(128, |s| s.len() + 1);
        if max_bytes == 0 || used.saturating_add(approx) > max_bytes {
            truncated = true;
            break;
        }
        used = used.saturating_add(approx);
        out.push(view);
    }
    (out, truncated)
}

fn bound_diff_entries(
    raw: &[WorkspaceDiffEntry],
    max_bytes: usize,
) -> (Vec<WorkspaceDiffEntryView>, bool) {
    bound_serialized_entries(raw, max_bytes)
}

fn bound_drift_entries(
    raw: &[WorkspaceDriftEntry],
    max_bytes: usize,
) -> (Vec<WorkspaceDriftEntryView>, bool) {
    bound_serialized_entries(raw, max_bytes)
}

async fn dispatch_workspace_tool(
    client: &mut crate::client::RpcClient,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
) -> Result<Value> {
    match name {
        "workspace_snapshot" => {
            let raw_host_path = req_string(&args, "host_path")?;
            if raw_host_path.trim().is_empty() {
                bail!("`host_path` must not be empty");
            }
            let host_path = resolve_host_path_string(Path::new(&raw_host_path))?;
            let branch = req_string(&args, "branch")?;
            let resp = client
                .snapshot_workspace(SnapshotWorkspaceRequest {
                    host_path,
                    branch,
                    message: opt_string(&args, "message").unwrap_or_default(),
                    author: opt_string(&args, "author").unwrap_or_default(),
                    git_repo: args
                        .get("git_repo")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .await
                .context("SnapshotWorkspace RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch,
                "commit": resp.commit.as_ref().map(WorkspaceCommitView::from),
                "file_count": resp.file_count,
                "total_bytes": resp.total_bytes,
                "new_blobs": resp.new_blobs,
                "reused_blobs": resp.reused_blobs,
                "git_head_oid": resp.git_head_oid,
                "git_branch": resp.git_branch,
                "git_is_clean": resp.git_is_clean,
            }))
        }
        "workspace_branches" => {
            let resp = client
                .list_workspace_branches(ListWorkspaceBranchesRequest {})
                .await
                .context("ListWorkspaceBranches RPC failed")?
                .into_inner();
            let branches: Vec<WorkspaceBranchView> = resp
                .branches
                .iter()
                .map(WorkspaceBranchView::from)
                .collect();
            Ok(json!({ "branches": branches }))
        }
        "workspace_fork" => {
            let resp = client
                .fork_workspace_branch(ForkWorkspaceBranchRequest {
                    source_branch: req_string(&args, "source_branch")?,
                    new_branch: req_string(&args, "new_branch")?,
                })
                .await
                .context("ForkWorkspaceBranch RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch.as_ref().map(WorkspaceBranchView::from)
            }))
        }
        "workspace_remove" => {
            let resp = client
                .delete_workspace_branch(DeleteWorkspaceBranchRequest {
                    branch: req_string(&args, "branch")?,
                })
                .await
                .context("DeleteWorkspaceBranch RPC failed")?
                .into_inner();
            Ok(json!({ "branch": resp.branch, "deleted": true }))
        }
        "workspace_diff" => {
            let max_output_bytes = match opt_u64(&args, "max_output_bytes")? {
                Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
                None => default_max_output_bytes,
            };
            let resp = client
                .diff_workspace(DiffWorkspaceRequest {
                    base_ref: req_string(&args, "base_ref")?,
                    target_ref: req_string(&args, "target_ref")?,
                    include_patch: args
                        .get("include_patch")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    context_lines: opt_u32(&args, "context_lines")?.unwrap_or(3),
                })
                .await
                .context("DiffWorkspace RPC failed")?
                .into_inner();
            let entries_total = resp.entries.len();
            let (entries, entries_truncated) = bound_diff_entries(&resp.entries, max_output_bytes);
            let (unified_patch, patch_total_bytes, patch_truncated) =
                bound_text(&resp.unified_patch, max_output_bytes);
            Ok(json!({
                "base_tree": resp.base_tree,
                "target_tree": resp.target_tree,
                "entries": entries,
                "entries_total": entries_total,
                "entries_truncated": entries_truncated,
                "stats": resp.stats.as_ref().map(WorkspaceDiffStatsView::from),
                "unified_patch": unified_patch,
                "patch_total_bytes": patch_total_bytes,
                "patch_truncated": patch_truncated,
                "truncated": entries_truncated || patch_truncated,
            }))
        }
        "workspace_push" => {
            let resp = client
                .sync_workspace_to_sandbox(SyncWorkspaceToSandboxRequest {
                    sandbox_id: req_string(&args, "sandbox_id")?,
                    branch: req_string(&args, "branch")?,
                    guest_path: opt_string(&args, "guest_path").unwrap_or_default(),
                    full_sync: args
                        .get("full_sync")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .await
                .context("SyncWorkspaceToSandbox RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch,
                "commit_id": resp.commit_id,
                "tree_id": resp.tree_id,
                "guest_path": resp.guest_path,
                "incremental": resp.incremental,
                "written_entries": resp.written_entries,
                "deleted_entries": resp.deleted_entries,
                "unchanged_entries": resp.unchanged_entries,
                "bytes_transferred": resp.bytes_transferred,
            }))
        }
        "workspace_pull" => {
            let resp = client
                .sync_workspace_from_sandbox(SyncWorkspaceFromSandboxRequest {
                    sandbox_id: req_string(&args, "sandbox_id")?,
                    branch: req_string(&args, "branch")?,
                    guest_path: opt_string(&args, "guest_path").unwrap_or_default(),
                    message: opt_string(&args, "message").unwrap_or_default(),
                    author: opt_string(&args, "author").unwrap_or_default(),
                })
                .await
                .context("SyncWorkspaceFromSandbox RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch,
                "commit": resp.commit.as_ref().map(WorkspaceCommitView::from),
                "parent_commit_id": resp.parent_commit_id,
                "file_count": resp.file_count,
                "total_bytes": resp.total_bytes,
                "new_blobs": resp.new_blobs,
                "reused_blobs": resp.reused_blobs,
                "diff_from_parent": resp.diff_from_parent.as_ref().map(WorkspaceDiffStatsView::from),
            }))
        }
        "workspace_merge_back" => {
            let raw_host_dir = req_string(&args, "host_dir")?;
            if raw_host_dir.trim().is_empty() {
                bail!("`host_dir` must not be empty");
            }
            let host_dir = resolve_host_path_string(Path::new(&raw_host_dir))?;
            let max_output_bytes = match opt_u64(&args, "max_output_bytes")? {
                Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
                None => default_max_output_bytes,
            };
            let drift_policy = match opt_string(&args, "drift_policy")
                .unwrap_or_else(|| "fail_on_conflict".to_string())
                .as_str()
            {
                "fail_on_conflict" => WorkspaceDriftPolicy::FailOnConflict,
                "fail_on_any_drift" => WorkspaceDriftPolicy::FailOnAnyDrift,
                "force_overwrite" => WorkspaceDriftPolicy::ForceOverwrite,
                other => bail!("unknown `drift_policy` value `{other}`"),
            };
            let git_mode = match opt_string(&args, "git_mode")
                .unwrap_or_else(|| "none".to_string())
                .as_str()
            {
                "none" => WorkspaceGitMergeMode::None,
                "working_tree" => WorkspaceGitMergeMode::WorkingTree,
                "new_branch" => WorkspaceGitMergeMode::NewBranch,
                other => bail!("unknown `git_mode` value `{other}`"),
            };
            let git_branch = opt_string(&args, "git_branch").unwrap_or_default();
            if git_mode == WorkspaceGitMergeMode::NewBranch && git_branch.is_empty() {
                bail!("`git_branch` is required when `git_mode` is `new_branch`");
            }
            let resp = client
                .merge_back_workspace(MergeBackWorkspaceRequest {
                    base_ref: opt_string(&args, "base_ref").unwrap_or_default(),
                    target_ref: req_string(&args, "target_ref")?,
                    host_dir,
                    dry_run: args
                        .get("dry_run")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    drift_policy: drift_policy as i32,
                    git_mode: git_mode as i32,
                    git_branch,
                    git_base_rev: opt_string(&args, "git_base_rev").unwrap_or_default(),
                    git_allow_dirty: args
                        .get("git_allow_dirty")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    commit_message: opt_string(&args, "commit_message").unwrap_or_default(),
                    author_name: opt_string(&args, "author_name").unwrap_or_default(),
                    author_email: opt_string(&args, "author_email").unwrap_or_default(),
                })
                .await
                .context("MergeBackWorkspace RPC failed")?
                .into_inner();
            let (unified_patch, patch_total_bytes, patch_truncated) =
                bound_text(&resp.unified_patch, max_output_bytes);
            let conflicting_drift_total = resp.conflicting_drift.len();
            let non_conflicting_drift_total = resp.non_conflicting_drift.len();
            let (conflicting_drift, conflict_truncated) =
                bound_drift_entries(&resp.conflicting_drift, max_output_bytes);
            let (non_conflicting_drift, non_conflict_truncated) =
                bound_drift_entries(&resp.non_conflicting_drift, max_output_bytes);
            let drift_truncated = conflict_truncated || non_conflict_truncated;
            Ok(json!({
                "applied": resp.applied,
                "dry_run": resp.dry_run,
                "base_tree": resp.base_tree,
                "target_tree": resp.target_tree,
                "stats": resp.stats.as_ref().map(WorkspaceDiffStatsView::from),
                "unified_patch": unified_patch,
                "patch_total_bytes": patch_total_bytes,
                "patch_truncated": patch_truncated,
                "conflicting_drift": conflicting_drift,
                "conflicting_drift_total": conflicting_drift_total,
                "non_conflicting_drift": non_conflicting_drift,
                "non_conflicting_drift_total": non_conflicting_drift_total,
                "drift_truncated": drift_truncated,
                "truncated": patch_truncated || drift_truncated,
                "git_branch": resp.git_branch,
                "git_commit_oid": resp.git_commit_oid,
            }))
        }
        other => bail!("unknown workspace MCP tool: {other}"),
    }
}

async fn dispatch_disk_tool(
    client: &mut crate::client::RpcClient,
    name: &str,
    args: Value,
) -> Result<Value> {
    match name {
        "pumice_disk_create" => {
            let id = req_string(&args, "id")?;
            if id.trim().is_empty() {
                bail!("argument `id` must not be empty");
            }
            let size_bytes = opt_u64(&args, "size_bytes")?
                .ok_or_else(|| anyhow!("missing required argument `size_bytes`"))?;
            if size_bytes == 0 {
                bail!("`size_bytes` must be >= 1");
            }
            let resp = client
                .create_disk(CreateDiskRequest {
                    id,
                    size_bytes,
                    label: opt_string(&args, "label").unwrap_or_default(),
                })
                .await
                .context("CreateDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateDiskView::from(&resp))?)
        }
        "pumice_disk_get" => {
            let disk_id = req_string(&args, "disk_id")?;
            let resp = client
                .get_disk(GetDiskRequest { disk_id })
                .await
                .context("GetDisk RPC failed")?
                .into_inner();
            let disk = resp.disk.context("daemon returned empty GetDiskResponse")?;
            Ok(serde_json::to_value(DiskView::from(&disk))?)
        }
        "pumice_disk_list" => {
            let resp = client
                .list_disks(ListDisksRequest {})
                .await
                .context("ListDisks RPC failed")?
                .into_inner();
            let views: Vec<DiskView> = resp.disks.iter().map(DiskView::from).collect();
            Ok(json!({ "disks": views }))
        }
        "pumice_disk_delete" => {
            let disk_id = req_string(&args, "disk_id")?;
            let resp = client
                .delete_disk(DeleteDiskRequest { disk_id })
                .await
                .context("DeleteDisk RPC failed")?
                .into_inner();
            Ok(json!({ "disk_id": resp.disk_id, "deleted": true }))
        }
        "pumice_disk_snapshot" => {
            let disk_id = req_string(&args, "disk_id")?;
            let snapshot_id = req_string(&args, "snapshot_id")?;
            let resp = client
                .snapshot_disk(SnapshotDiskRequest {
                    disk_id,
                    snapshot_id,
                })
                .await
                .context("SnapshotDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(SnapshotDiskView::from(&resp))?)
        }
        "pumice_disk_clone" => {
            let source_disk_id = req_string(&args, "source_disk_id")?;
            let new_disk_id = req_string(&args, "new_disk_id")?;
            let source_snapshot_id = opt_string(&args, "source_snapshot_id").unwrap_or_default();
            let resp = client
                .clone_disk(CloneDiskRequest {
                    source_disk_id,
                    source_snapshot_id,
                    new_disk_id,
                })
                .await
                .context("CloneDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CloneDiskView::from(&resp))?)
        }
        "pumice_disk_rollback" => {
            let disk_id = req_string(&args, "disk_id")?;
            let snapshot_id = req_string(&args, "snapshot_id")?;
            let resp = client
                .rollback_disk(RollbackDiskRequest {
                    disk_id,
                    snapshot_id,
                })
                .await
                .context("RollbackDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(RollbackDiskView::from(&resp))?)
        }
        other => bail!("unknown disk MCP tool: {other}"),
    }
}

fn validate_object_args(args: &Value, allowed_keys: &[&str]) -> Result<()> {
    let obj = args
        .as_object()
        .ok_or_else(|| anyhow!("tool arguments must be a JSON object"))?;
    for key in obj.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            bail!("unexpected argument `{key}`");
        }
    }
    Ok(())
}

fn validate_pty_session_id_arg(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 {
        bail!("argument `session_id` must be 1..=64 bytes");
    }
    if id == "." || id == ".." {
        bail!("invalid `session_id` `{id}`");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "argument `session_id` `{id}` contains invalid characters; only ASCII letters, \
             digits, '-', '_', and '.' are allowed"
        );
    }
    Ok(())
}

fn resolve_images_dir_arg(args: &Value) -> Result<PathBuf> {
    let explicit = match args.get("images_dir") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                bail!("argument `images_dir` must not be empty or whitespace-only");
            }
            Some(PathBuf::from(s))
        }
        Some(_) => bail!("argument `images_dir` must be a string"),
    };
    Ok(resolve_images_dir(explicit.as_deref()))
}

async fn dispatch_image_tool(name: &str, args: Value) -> Result<Value> {
    match name {
        "pumice_image_list" | "pumice_image_gc" => validate_object_args(&args, &["images_dir"])?,
        "pumice_image_inspect" | "pumice_image_rm" => {
            validate_object_args(&args, &["name", "images_dir"])?;
        }
        other => bail!("unknown image MCP tool: {other}"),
    }
    let images_dir = resolve_images_dir_arg(&args)?;
    let tool_name = name.to_string();
    tokio::task::spawn_blocking(move || match tool_name.as_str() {
        "pumice_image_list" => {
            let images = list_images(&images_dir)?;
            Ok(json!({
                "images_dir": images_dir.display().to_string(),
                "images": images,
            }))
        }
        "pumice_image_inspect" => {
            let image_name = req_string(&args, "name")?;
            let view = inspect_image(&images_dir, &image_name)?;
            Ok(serde_json::to_value(view)?)
        }
        "pumice_image_rm" => {
            let image_name = req_string(&args, "name")?;
            let removed_dir = remove_image(&images_dir, &image_name)?;
            Ok(json!({
                "name": image_name,
                "image_dir": removed_dir.display().to_string(),
                "removed": true,
            }))
        }
        "pumice_image_gc" => {
            let report = gc_images(&images_dir)?;
            Ok(serde_json::to_value(report)?)
        }
        other => bail!("unknown image MCP tool: {other}"),
    })
    .await
    .context("image MCP tool worker panicked")?
}

fn parse_pty_session_list_request(args: &Value) -> Result<ListPtySessionsRequest> {
    validate_object_args(args, &["sandbox_id"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    Ok(ListPtySessionsRequest { sandbox_id })
}

fn parse_pty_session_close_request(args: &Value) -> Result<ClosePtySessionRequest> {
    validate_object_args(args, &["sandbox_id", "session_id", "signal"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    let session_id = req_string(args, "session_id")?;
    validate_pty_session_id_arg(&session_id)?;
    let signal = match args.get("signal") {
        None | Some(Value::Null) => 0,
        Some(v) => {
            let raw = v
                .as_i64()
                .ok_or_else(|| anyhow!("argument `signal` must be a non-negative integer"))?;
            if raw < 0 {
                bail!("argument `signal` must be >= 0");
            }
            i32::try_from(raw).map_err(|_| anyhow!("argument `signal` out of i32 range: {raw}"))?
        }
    };
    Ok(ClosePtySessionRequest {
        sandbox_id,
        session_id,
        signal,
    })
}

async fn dispatch_pty_tool(
    client: &mut crate::client::RpcClient,
    name: &str,
    args: Value,
) -> Result<Value> {
    match name {
        "pumice_pty_session_list" => {
            let req = parse_pty_session_list_request(&args)?;
            let sandbox_id = req.sandbox_id.clone();
            let resp = client
                .list_pty_sessions(req)
                .await
                .context("ListPtySessions RPC failed")?
                .into_inner();
            let views: Vec<PtySessionView> =
                resp.sessions.iter().map(PtySessionView::from).collect();
            Ok(json!({
                "sandbox_id": sandbox_id,
                "sessions": views,
            }))
        }
        "pumice_pty_session_close" => {
            let req = parse_pty_session_close_request(&args)?;
            let resp = client
                .close_pty_session(req)
                .await
                .context("ClosePtySession RPC failed")?
                .into_inner();
            Ok(json!({
                "sandbox_id": resp.sandbox_id,
                "session_id": resp.session_id,
                "closed": resp.closed,
            }))
        }
        other => bail!("unknown PTY MCP tool: {other}"),
    }
}

fn parse_update_sandbox_network_request(args: &Value) -> Result<UpdateSandboxNetworkRequest> {
    validate_object_args(args, &["sandbox_id", "network"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    let network_val = args
        .get("network")
        .filter(|v| !v.is_null())
        .ok_or_else(|| anyhow!("missing required object argument `network`"))?;
    let network = parse_network_config_object(network_val, None)?;
    Ok(UpdateSandboxNetworkRequest {
        sandbox_id,
        network: Some(network),
    })
}

fn parse_reload_secrets_request(args: &Value) -> Result<ReloadSecretsRequest> {
    validate_object_args(args, &["sandbox_id", "secrets"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    let secrets = match args.get("secrets") {
        None | Some(Value::Null) => Vec::new(),
        Some(raw) => parse_secrets_list(raw, None)?,
    };
    Ok(ReloadSecretsRequest {
        sandbox_id,
        secrets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_capture_preserves_small_output() {
        let mut cap = BoundedCapture::new(64);
        cap.push(b"hello ");
        cap.push(b"world");
        assert!(!cap.is_truncated());
        assert_eq!(cap.total_bytes(), 11);
        assert_eq!(cap.into_string_lossy(), "hello world");
    }

    #[test]
    fn bounded_capture_truncates_head_and_tail() {
        let mut cap = BoundedCapture::new(20);
        cap.push(b"0123456789");
        cap.push(b"ABCDEFGHIJ");
        cap.push(b"abcdefghij");
        assert!(cap.is_truncated());
        assert_eq!(cap.total_bytes(), 30);
        let text = cap.into_string_lossy();
        assert!(text.starts_with("0123456789"), "text={text}");
        assert!(text.ends_with("abcdefghij"), "text={text}");
        assert!(text.contains("truncated 10 bytes"), "text={text}");
    }

    #[test]
    fn bound_diff_entries_caps_large_lists() {
        let entries: Vec<WorkspaceDiffEntry> = (0..20)
            .map(|i| WorkspaceDiffEntry {
                path: format!("dir/file_{i:02}.rs"),
                kind: pumice_proto::v1::WorkspaceDiffKind::Added as i32,
                old_kind: String::new(),
                new_kind: "file".to_string(),
                old_size: 0,
                new_size: 100,
            })
            .collect();
        let (bounded, truncated) = bound_diff_entries(&entries, 300);
        assert!(truncated);
        assert!(!bounded.is_empty() && bounded.len() < 20);

        let (empty, empty_trunc) = bound_diff_entries(&entries, 0);
        assert!(empty.is_empty());
        assert!(empty_trunc);

        // Strict bound: if max_bytes is smaller than a single entry, nothing is emitted.
        let (too_small, small_trunc) = bound_diff_entries(&entries, 10);
        assert!(too_small.is_empty());
        assert!(small_trunc);
    }

    #[test]
    fn bound_drift_entries_enforces_byte_budget() {
        let entries: Vec<WorkspaceDriftEntry> = (0..10)
            .map(|i| WorkspaceDriftEntry {
                path: format!("src/mod_{i}.rs"),
                reason: "modified on host since base".to_string(),
            })
            .collect();
        let (bounded, truncated) = bound_drift_entries(&entries, 180);
        assert!(truncated);
        assert!(!bounded.is_empty() && bounded.len() < 10);

        let (too_small, small_trunc) = bound_drift_entries(&entries, 5);
        assert!(too_small.is_empty());
        assert!(small_trunc);
    }

    #[test]
    fn parse_network_and_workspace_validation_edge_cases() {
        // Null optional arrays on network config must work cleanly.
        let parsed = parse_network_config(
            &json!({ "network": { "enabled": true, "allowed_hosts": null, "secrets": null } }),
            None,
        )
        .unwrap()
        .unwrap();
        assert!(parsed.enabled);
        assert!(parsed.allowed_hosts.is_empty());
        assert!(parsed.secrets.is_empty());

        // Duplicate secret placeholder names must be rejected.
        let dup_err = parse_network_config(
            &json!({
                "network": {
                    "enabled": true,
                    "secrets": [
                        { "name": "K", "allowed_hosts": ["api.example.com"], "host_env_var": "A" },
                        { "name": "K", "allowed_hosts": ["api.example.com"], "host_env_var": "B" }
                    ]
                }
            }),
            None,
        )
        .unwrap_err();
        assert!(dup_err.to_string().contains("duplicate secret"));

        // Whitespace-only host_env_var or workspace fields must be rejected.
        let ws_secret_err = parse_network_config(
            &json!({
                "network": {
                    "enabled": true,
                    "secrets": [
                        { "name": "K", "allowed_hosts": ["api.example.com"], "host_env_var": "  " }
                    ]
                }
            }),
            None,
        )
        .unwrap_err();
        assert!(ws_secret_err.to_string().contains("whitespace"));

        let ws_branch_err =
            parse_workspace_config(&json!({ "workspace": { "branch": "   " } })).unwrap_err();
        assert!(ws_branch_err.to_string().contains("whitespace"));
    }

    #[test]
    fn checkpoint_tree_json_orders_roots_children_and_cycles() {
        let mk = |id: &str, parent: &str, ts: u64| CheckpointInfo {
            id: id.to_string(),
            name: id.to_string(),
            source_sandbox_id: "sb-1".to_string(),
            vcpu_count: 1,
            mem_size_mib: 256,
            memory_file_bytes: 1,
            created_at_unix_ms: ts,
            ref_count: 0,
            labels: HashMap::new(),
            asset_version: String::new(),
            parent_checkpoint_id: parent.to_string(),
            depth: 0,
            child_count: 0,
            descendant_ref_count: 0,
        };
        let forest = build_checkpoint_tree_json(&[
            mk("c1", "c0", 20),
            mk("c0", "", 10),
            mk("cyc-a", "cyc-b", 30),
            mk("cyc-b", "cyc-a", 40),
        ]);
        assert_eq!(forest.len(), 2);
        assert_eq!(forest[0].checkpoint.id, "c0");
        assert_eq!(forest[0].children.len(), 1);
        assert_eq!(forest[0].children[0].checkpoint.id, "c1");
        assert_eq!(forest[1].checkpoint.id, "cyc-a");
        assert_eq!(forest[1].children[0].checkpoint.id, "cyc-b");
    }

    #[test]
    fn parse_network_and_workspace_config_validates_zero_trust() {
        let mut env = HashMap::new();
        env.insert("OPENAI_API_KEY".to_string(), "sk-leak".to_string());
        let bad = json!({
            "network": {
                "enabled": true,
                "secrets": [{
                    "name": "OPENAI_API_KEY",
                    "allowed_hosts": ["api.openai.com"],
                    "host_env_var": "HOST_OPENAI"
                }]
            }
        });
        let _ = parse_network_config(&bad, Some(&env)).unwrap_err();

        let missing_src = json!({
            "network": {
                "secrets": [{
                    "name": "TOKEN",
                    "allowed_hosts": ["example.com"]
                }]
            }
        });
        let _ = parse_network_config(&missing_src, None).unwrap_err();

        let empty_ws = json!({ "workspace": {} });
        let _ = parse_workspace_config(&empty_ws).unwrap_err();
    }

    #[test]
    fn parse_network_tls_mitm_and_disk_config_validation() {
        let valid = json!({
            "network": {
                "enabled": true,
                "allowed_hosts": ["api.openai.com:443"],
                "upstream_tls_mode": "matched",
                "upstream_tls_hosts": ["api.openai.com"],
                "enable_mitm": true,
                "mitm_hosts": ["api.openai.com:443"],
                "mitm_ca_guest_path": "/etc/ssl/pumice-mitm.crt"
            },
            "disk": {
                "disk_id": "work-disk",
                "mount_path": "/mnt/work",
                "read_only": true
            }
        });
        let net = parse_network_config(&valid, None).unwrap().unwrap();
        assert_eq!(
            net.upstream_tls_mode,
            ProxyUpstreamTlsMode::MatchedHosts as i32
        );
        assert_eq!(net.upstream_tls_hosts, vec!["api.openai.com"]);
        assert!(net.enable_mitm);
        assert_eq!(net.mitm_hosts, vec!["api.openai.com:443"]);
        assert_eq!(net.mitm_ca_guest_path, "/etc/ssl/pumice-mitm.crt");

        let disk = parse_disk_config(&valid).unwrap().unwrap();
        assert_eq!(disk.disk_id, "work-disk");
        assert_eq!(disk.mount_path, "/mnt/work");
        assert!(disk.read_only);

        // Contradictions must fail cleanly.
        let _ = parse_network_config(
            &json!({ "network": { "enabled": true, "upstream_tls_mode": "all", "upstream_tls_hosts": ["a.com"] } }),
            None,
        )
        .unwrap_err();
        let _ = parse_network_config(
            &json!({ "network": { "enabled": true, "mitm_hosts": ["a.com:443"] } }),
            None,
        )
        .unwrap_err();
        let _ = parse_network_config(
            &json!({ "network": { "enabled": true, "mitm_ca_guest_path": "/tmp/ca.pem" } }),
            None,
        )
        .unwrap_err();
        let _ = parse_network_config(
            &json!({ "network": { "enabled": false, "enable_mitm": true } }),
            None,
        )
        .unwrap_err();
        let _ =
            parse_disk_config(&json!({ "disk": { "disk_id": "d1", "mount_path": "relative" } }))
                .unwrap_err();
        let _ = parse_disk_config(&json!({ "disk": { "disk_id": "../escape" } })).unwrap_err();
    }

    #[test]
    fn tool_definitions_include_v03_image_and_pty_tools() {
        let defs = tool_definitions();
        let tools = defs.as_array().unwrap();
        let by_name: HashMap<&str, &Value> = tools
            .iter()
            .map(|t| (t["name"].as_str().unwrap(), t))
            .collect();

        for (name, required) in [
            ("pumice_image_list", vec![]),
            ("pumice_image_inspect", vec!["name"]),
            ("pumice_image_rm", vec!["name"]),
            ("pumice_image_gc", vec![]),
            ("pumice_pty_session_list", vec!["sandbox_id"]),
            ("pumice_pty_session_close", vec!["sandbox_id", "session_id"]),
        ] {
            let tool = by_name
                .get(name)
                .unwrap_or_else(|| panic!("missing tool definition `{name}`"));
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            if required.is_empty() {
                assert!(tool["inputSchema"].get("required").is_none());
            } else {
                let req: Vec<&str> = tool["inputSchema"]["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                assert_eq!(req, required);
            }
        }
    }

    #[test]
    fn pty_session_mcp_request_validation_rejects_bad_inputs() {
        let _ = parse_pty_session_list_request(&json!({})).unwrap_err();
        let _ = parse_pty_session_list_request(&json!({ "sandbox_id": "  " })).unwrap_err();
        let _ = parse_pty_session_list_request(&json!({ "sandbox_id": "sb-1", "extra": 1 }))
            .unwrap_err();
        let _ = parse_pty_session_list_request(&json!("not-an-object")).unwrap_err();
        let list_req = parse_pty_session_list_request(&json!({ "sandbox_id": "sb-1" })).unwrap();
        assert_eq!(list_req.sandbox_id, "sb-1");

        let _ = parse_pty_session_close_request(&json!({ "sandbox_id": "sb-1" })).unwrap_err();
        let _ = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "  "
        }))
        .unwrap_err();
        for bad_sid in [".", "..", "../etc", "a/b", &"a".repeat(65)] {
            let _ = parse_pty_session_close_request(&json!({
                "sandbox_id": "sb-1",
                "session_id": bad_sid
            }))
            .unwrap_err();
        }
        let _ = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "dev",
            "extra": true
        }))
        .unwrap_err();
        let _ = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "dev",
            "signal": -1
        }))
        .unwrap_err();
        let _ = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "dev",
            "signal": "SIGTERM"
        }))
        .unwrap_err();
        let _ = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "dev",
            "signal": (i64::from(i32::MAX)) + 1
        }))
        .unwrap_err();

        let close_default = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "dev",
            "signal": null
        }))
        .unwrap();
        assert_eq!(close_default.signal, 0);

        let close_sigterm = parse_pty_session_close_request(&json!({
            "sandbox_id": "sb-1",
            "session_id": "dev",
            "signal": 15
        }))
        .unwrap();
        assert_eq!(close_sigterm.sandbox_id, "sb-1");
        assert_eq!(close_sigterm.session_id, "dev");
        assert_eq!(close_sigterm.signal, 15);
    }

    #[tokio::test]
    async fn image_mcp_tools_lifecycle_works_without_daemon_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        std::fs::create_dir_all(&images_dir).unwrap();
        let unused_socket = tmp.path().join("missing.sock");

        // Validation errors: empty/non-string images_dir and unsafe image names.
        let (_tx, rx) = oneshot::channel();
        let _ = dispatch_tool_call(
            &unused_socket,
            "pumice_image_list",
            json!({ "images_dir": "   " }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap_err();
        let (_tx, rx) = oneshot::channel();
        let _ = dispatch_tool_call(
            &unused_socket,
            "pumice_image_list",
            json!({ "images_dir": 42 }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap_err();
        let (_tx, rx) = oneshot::channel();
        let _ = dispatch_tool_call(
            &unused_socket,
            "pumice_image_list",
            json!("not-an-object"),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap_err();
        let (_tx, rx) = oneshot::channel();
        let _ = dispatch_tool_call(
            &unused_socket,
            "pumice_image_gc",
            json!({ "image_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap_err();
        let (_tx, rx) = oneshot::channel();
        let _ = dispatch_tool_call(
            &unused_socket,
            "pumice_image_inspect",
            json!({ "name": "../escape", "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap_err();

        // Empty store returns empty list & zero-op GC.
        let (_tx, rx) = oneshot::channel();
        let empty_ls = dispatch_tool_call(
            &unused_socket,
            "pumice_image_list",
            json!({ "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap();
        assert_eq!(empty_ls["images"].as_array().unwrap().len(), 0);

        let (_tx, rx) = oneshot::channel();
        let empty_gc = dispatch_tool_call(
            &unused_socket,
            "pumice_image_gc",
            json!({ "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap();
        assert_eq!(empty_gc["removed_blobs"], 0);
        assert_eq!(empty_gc["remaining_images"], 0);

        // Populate two CAS-backed images sharing a 4 KiB blob.
        let cas_dir = crate::image_build::resolve_image_cas_dir(&images_dir);
        let store = pumice_cas::ImageCasStore::open(&cas_dir).unwrap();
        let shared = vec![0xAAu8; 4096];
        let only_a = vec![0xBBu8; 4096];
        let only_b = vec![0xCCu8; 4096];

        for (name, extra) in [("img-a", &only_a), ("img-b", &only_b)] {
            let dir = images_dir.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let rootfs_file = dir.join("rootfs.erofs");
            std::fs::write(&rootfs_file, [shared.as_slice(), extra.as_slice()].concat()).unwrap();
            let manifest = json!({
                "asset_version": "oci-v1",
                "assets": {
                    "vmlinux": { "filename": "vmlinux", "sha256": "deadbeef" },
                    "rootfs": { "filename": "rootfs.erofs", "fs_type": "erofs", "size_bytes": 8192, "sha256": "cafebabe" }
                },
                "image_config": {
                    "name": name,
                    "source_ref": format!("demo/{name}:latest"),
                    "working_dir": "/work",
                    "env": { "FOO": "bar" }
                }
            });
            std::fs::write(
                dir.join("manifest.json"),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            )
            .unwrap();

            let rootfs_tree = tmp.path().join(format!("tree-{name}"));
            std::fs::create_dir_all(&rootfs_tree).unwrap();
            std::fs::write(rootfs_tree.join("shared.bin"), &shared).unwrap();
            std::fs::write(rootfs_tree.join("unique.bin"), extra).unwrap();

            store
                .import_rootfs_dir(name, "erofs", Some(&dir), &rootfs_tree)
                .unwrap();
        }

        let (_tx, rx) = oneshot::channel();
        let listed = dispatch_tool_call(
            &unused_socket,
            "pumice_image_list",
            json!({ "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap();
        let imgs = listed["images"].as_array().unwrap();
        assert_eq!(imgs.len(), 2);
        assert_eq!(imgs[0]["name"], "img-a");
        assert_eq!(imgs[1]["name"], "img-b");
        assert_eq!(imgs[1]["cas"]["dedup_bytes_saved"], 4096);

        let (_tx, rx) = oneshot::channel();
        let inspected = dispatch_tool_call(
            &unused_socket,
            "pumice_image_inspect",
            json!({ "name": "img-b", "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap();
        assert_eq!(inspected["name"], "img-b");
        assert_eq!(inspected["rootfs_fs"], "erofs");
        assert_eq!(inspected["image_config"]["working_dir"], "/work");
        assert_eq!(inspected["cas"]["shared_blob_count"], 1);
        assert_eq!(inspected["cas"]["unique_blob_count"], 1);

        let (_tx, rx) = oneshot::channel();
        let removed = dispatch_tool_call(
            &unused_socket,
            "pumice_image_rm",
            json!({ "name": "img-a", "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap();
        assert_eq!(removed["removed"], true);
        assert_eq!(removed["name"], "img-a");

        let (_tx, rx) = oneshot::channel();
        let gc = dispatch_tool_call(
            &unused_socket,
            "pumice_image_gc",
            json!({ "images_dir": images_dir }),
            DEFAULT_MAX_OUTPUT_BYTES,
            rx,
        )
        .await
        .unwrap();
        assert_eq!(gc["removed_blobs"], 1);
        assert_eq!(gc["reclaimed_bytes"], 4096);
        assert_eq!(gc["remaining_images"], 1);
        assert_eq!(gc["remaining_blobs"], 2);
    }

    #[test]
    fn hot_reload_mcp_schemas_and_validation() {
        let defs = tool_definitions();
        let tools = defs.as_array().unwrap();
        let by_name: HashMap<&str, &Value> = tools
            .iter()
            .map(|t| (t["name"].as_str().unwrap(), t))
            .collect();

        for (name, required) in [
            ("sandbox_update_network", vec!["sandbox_id", "network"]),
            ("sandbox_reload_secrets", vec!["sandbox_id"]),
        ] {
            let tool = by_name
                .get(name)
                .unwrap_or_else(|| panic!("missing tool `{name}`"));
            assert_eq!(tool["inputSchema"]["type"], "object");
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            let req: Vec<&str> = tool["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(req, required);
        }

        // Valid update-network enable & disable payloads.
        let enable_req = parse_update_sandbox_network_request(&json!({
            "sandbox_id": "sb-1",
            "network": {
                "enabled": true,
                "allowed_hosts": ["api.openai.com:443"],
                "upstream_tls_mode": "matched",
                "upstream_tls_hosts": ["api.openai.com"],
                "secrets": [{
                    "name": "OPENAI_API_KEY",
                    "allowed_hosts": ["api.openai.com"],
                    "host_env_var": "HOST_OPENAI_KEY"
                }]
            }
        }))
        .unwrap();
        assert_eq!(enable_req.sandbox_id, "sb-1");
        assert!(enable_req.network.as_ref().unwrap().enabled);

        let disable_req = parse_update_sandbox_network_request(&json!({
            "sandbox_id": "sb-1",
            "network": { "enabled": false }
        }))
        .unwrap();
        assert!(!disable_req.network.as_ref().unwrap().enabled);

        // Reject missing/bad/unknown keys on sandbox_update_network.
        for bad in [
            json!({ "sandbox_id": "sb-1" }),
            json!({ "sandbox_id": "sb-1", "network": null }),
            json!({ "sandbox_id": "   ", "network": { "enabled": false } }),
            json!({ "sandbox_id": "sb-1", "network": { "enabled": false }, "extra": 1 }),
            json!({ "sandbox_id": "sb-1", "network": { "enabled": true, "bogus": 1 } }),
            json!({
                "sandbox_id": "sb-1",
                "network": {
                    "enabled": true,
                    "secrets": [{
                        "name": "K",
                        "allowed_hosts": ["api.example.com"],
                        "host_env_var": "V",
                        "extra_secret_key": true
                    }]
                }
            }),
            json!({ "sandbox_id": "sb-1", "network": { "enabled": false, "allowed_hosts": ["a.com"] } }),
            json!({ "sandbox_id": "sb-1", "network": { "enabled": "yes" } }),
            json!({ "sandbox_id": "sb-1", "network": { "enabled": true, "upstream_tls_mode": "matched" } }),
            json!({ "sandbox_id": "sb-1", "network": { "enabled": true, "upstream_tls_mode": "matched", "upstream_tls_hosts": [] } }),
        ] {
            let _ = parse_update_sandbox_network_request(&bad).unwrap_err();
        }

        // Valid reload-secrets payloads (in-place omitted, empty, and replacement).
        let in_place = parse_reload_secrets_request(&json!({ "sandbox_id": "sb-1" })).unwrap();
        assert!(in_place.secrets.is_empty());

        let replace = parse_reload_secrets_request(&json!({
            "sandbox_id": "sb-1",
            "secrets": [{
                "name": "NEW_KEY",
                "allowed_hosts": ["api.anthropic.com"],
                "host_file_path": "relative/anthropic.key",
                "inject_body": true
            }]
        }))
        .unwrap();
        assert_eq!(replace.secrets.len(), 1);
        assert_eq!(replace.secrets[0].name, "NEW_KEY");
        assert!(replace.secrets[0].inject_body);
        assert!(Path::new(&replace.secrets[0].host_file_path).is_absolute());

        for bad in [
            json!({}),
            json!({ "sandbox_id": "   " }),
            json!({ "sandbox_id": "sb-1", "unknown": true }),
            json!({ "sandbox_id": "sb-1", "secrets": "not-an-array" }),
            json!({
                "sandbox_id": "sb-1",
                "secrets": [{
                    "name": "K",
                    "allowed_hosts": ["api.example.com"],
                    "host_env_var": "V",
                    "extra": 1
                }]
            }),
            json!({
                "sandbox_id": "sb-1",
                "secrets": [{
                    "name": "HTTP_PROXY",
                    "allowed_hosts": ["api.example.com"],
                    "host_env_var": "V"
                }]
            }),
            json!({
                "sandbox_id": "sb-1",
                "secrets": [
                    { "name": "DUP", "allowed_hosts": ["a.com"], "host_env_var": "V1" },
                    { "name": "DUP", "allowed_hosts": ["b.com"], "host_env_var": "V2" }
                ]
            }),
        ] {
            let _ = parse_reload_secrets_request(&bad).unwrap_err();
        }
    }
}

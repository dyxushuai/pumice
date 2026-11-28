//! MCP tool schemas, dispatch, and bounded stream output truncation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use pumice_proto::v1::{
    CommandExit, CommandExitStatus, CreateCheckpointRequest, CreateSandboxRequest,
    ForkSandboxRequest, GetCapabilitiesRequest, GetSandboxRequest, ListCheckpointsRequest,
    ListSandboxesRequest, RemoveCheckpointRequest, RemoveSandboxRequest, RollbackSandboxRequest,
    RunCommandRequest, run_command_event,
};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio_stream::StreamExt;

use crate::archive::{
    DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits, copy_from_sandbox,
    copy_to_sandbox,
};
use crate::client::connect_uds;
use crate::output::{
    CapabilitiesView, CheckpointView, CopyView, CreateCheckpointView, CreateSandboxView,
    ForkSandboxView, RollbackSandboxView, SandboxView, exit_status_name,
};

/// Default per-stream capture limit in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Default command timeout in milliseconds (60 seconds).
pub const DEFAULT_MCP_TIMEOUT_MS: u64 = 60_000;

/// Maximum permitted command timeout in milliseconds (600 seconds).
pub const MAX_MCP_TIMEOUT_MS: u64 = 600_000;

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
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "sandbox_capabilities",
            "description": "Query daemon capabilities, host KVM status, and offline asset readiness.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_create",
            "description": "Boot a fresh isolated microVM sandbox from the offline base image.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "vcpus": { "type": "integer", "minimum": 1 },
                    "mem_mib": { "type": "integer", "minimum": 64 },
                    "cold": { "type": "boolean" },
                    "assets_dir": { "type": "string" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "labels": { "type": "object", "additionalProperties": { "type": "string" } },
                    "boot_timeout_ms": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_list",
            "description": "List active and recently failed sandboxes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "parent_checkpoint_id": { "type": "string" },
                    "labels": { "type": "object", "additionalProperties": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_get",
            "description": "Inspect detailed metadata and state for a single sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_run",
            "description": "Execute a non-interactive command inside a sandbox with bounded stdout/stderr capture and timeout/cancel propagation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "argv": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1
                    },
                    "cwd": { "type": "string" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000 },
                    "max_output_bytes": { "type": "integer", "minimum": 0 }
                },
                "required": ["sandbox_id", "argv"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_copy_to",
            "description": "Copy a local host file or directory (as tar.gz) into a sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "host_path": { "type": "string" },
                    "guest_path": { "type": "string" }
                },
                "required": ["sandbox_id", "host_path", "guest_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_copy_from",
            "description": "Copy a single file or directory archive from a sandbox back to the host safely.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "guest_path": { "type": "string" },
                    "host_path": { "type": "string" },
                    "max_bytes": { "type": "integer", "minimum": 1 },
                    "max_files": { "type": "integer", "minimum": 1 }
                },
                "required": ["sandbox_id", "guest_path", "host_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_remove",
            "description": "Stop and remove a sandbox, releasing its VMM process and RAM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "force": { "type": "boolean" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "checkpoint_create",
            "description": "Capture a named warm baseline checkpoint (C0) from a READY sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "name": { "type": "string" },
                    "labels": { "type": "object", "additionalProperties": { "type": "string" } }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "checkpoint_list",
            "description": "List stored checkpoints, optionally filtered by sandbox, labels, direct parent, or ancestor subtree.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "parent_checkpoint_id": { "type": "string" },
                    "ancestor_checkpoint_id": { "type": "string" },
                    "labels": { "type": "object", "additionalProperties": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "checkpoint_remove",
            "description": "Remove a stored checkpoint (or recursively remove an entire unreferenced subtree).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint_id": { "type": "string" },
                    "force": { "type": "boolean" },
                    "recursive": { "type": "boolean" }
                },
                "required": ["checkpoint_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_fork",
            "description": "Fork a new isolated sandbox from a warm baseline checkpoint (C0).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint_id": { "type": "string" },
                    "name": { "type": "string" },
                    "labels": { "type": "object", "additionalProperties": { "type": "string" } },
                    "prewarm_hot_pages": { "type": "boolean" }
                },
                "required": ["checkpoint_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "sandbox_rollback",
            "description": "Roll back a forked sandbox in place to its parent warm baseline checkpoint.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"],
                "additionalProperties": false
            }
        }
    ])
}

/// Dispatch a single MCP `tools/call` invocation to `pumiced`.
pub async fn dispatch_tool_call(
    socket_path: &Path,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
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
            let resp = client
                .create_sandbox(CreateSandboxRequest {
                    name: opt_string(&args, "name").unwrap_or_default(),
                    vcpu_count: opt_u32(&args, "vcpus")?.unwrap_or(0),
                    mem_size_mib: opt_u32(&args, "mem_mib")?.unwrap_or(0),
                    env: opt_string_map(&args, "env")?,
                    labels: opt_string_map(&args, "labels")?,
                    assets_dir: opt_string(&args, "assets_dir").unwrap_or_default(),
                    boot_timeout_ms: opt_u64(&args, "boot_timeout_ms")?.unwrap_or(0),
                    network: None,
                    workspace: None,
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
            Ok(json!({ "checkpoints": views }))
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
            let resp = client
                .fork_sandbox(ForkSandboxRequest {
                    checkpoint_id,
                    name: opt_string(&args, "name").unwrap_or_default(),
                    labels: opt_string_map(&args, "labels")?,
                    prewarm_hot_pages: prewarm,
                    network: None,
                    workspace: None,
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
        other => bail!("unknown MCP tool: {other}"),
    }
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
        cwd: opt_string(&args, "cwd").unwrap_or_default(),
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
}

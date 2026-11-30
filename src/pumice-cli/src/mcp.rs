//! Strict stdio JSON-RPC 2.0 MCP server (`pumice mcp`).
//!
//! Stdout hygiene invariant: ZERO logs, warnings, or banners may ever be written to `stdout`.
//! Every line emitted on `stdout` is a single valid JSON-RPC 2.0 frame; all diagnostics go
//! exclusively to `stderr`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use clap::{Args, ValueEnum};
use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::commands::CommandContext;
use crate::commands::daemon::ensure_daemon_running;
use crate::mcp_tools::{
    DEFAULT_MAX_OUTPUT_BYTES, agent_tool_definitions, dispatch_agent_tool_call, dispatch_tool_call,
    is_agent_tool, tool_definitions,
};
use crate::remote_http::{
    DEFAULT_MAX_RESPONSE_BYTES, RemoteHttpClient, extract_gateway_error_detail,
};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// MCP tool exposure profile for local UDS mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum McpProfile {
    /// Full 36-tool host operator surface (default).
    #[default]
    Full,
    /// Policy-safe 7-tool agent surface (`sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`,
    /// `sandbox_checkpoint`, `sandbox_rollback`, `sandbox_fork`, `workspace_diff`).
    Agent,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// Automatically start `pumiced` if it is not yet running (local UDS mode only).
    #[arg(long)]
    pub auto_start_daemon: bool,

    /// Default per-stream output capture cap in bytes for `sandbox_run` / `sandbox_exec`.
    #[arg(long, default_value_t = DEFAULT_MAX_OUTPUT_BYTES)]
    pub max_output_bytes: usize,

    /// Remote `pumiced` HTTP/HTTPS gateway URL for stdio-to-HTTP MCP bridging (e.g. `https://kvm-host:8443`).
    #[arg(long, env = "PUMICE_REMOTE_URL")]
    pub remote_url: Option<String>,

    /// Bearer token for remote `/mcp` authentication (Agent or Operator token). Never logged.
    #[arg(long, env = "PUMICE_AGENT_TOKEN")]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` `--remote-url` TLS verification.
    #[arg(long, env = "PUMICE_CA_CERT", value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Tool surface profile in local UDS mode (`full` or `agent`).
    #[arg(long, value_enum, default_value_t = McpProfile::Full)]
    pub profile: McpProfile,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Default)]
struct CancelRegistry {
    inflight: Mutex<HashMap<String, oneshot::Sender<()>>>,
}

impl CancelRegistry {
    fn register(&self, id: &Value) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let key = id_key(id);
        if let Ok(mut map) = self.inflight.lock() {
            map.insert(key, tx);
        }
        rx
    }

    fn remove(&self, id: &Value) {
        let key = id_key(id);
        if let Ok(mut map) = self.inflight.lock() {
            map.remove(&key);
        }
    }

    fn cancel(&self, id: &Value) {
        let key = id_key(id);
        let sender = self
            .inflight
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&key));
        if let Some(tx) = sender {
            let _ = tx.send(());
        }
    }

    fn cancel_all(&self) {
        let senders: Vec<_> = self
            .inflight
            .lock()
            .map(|mut map| map.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        for tx in senders {
            let _ = tx.send(());
        }
    }
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

pub async fn execute(ctx: &CommandContext, args: McpArgs) -> Result<ExitCode> {
    if let Some(remote_url) = args.remote_url {
        let client = RemoteHttpClient::new_with_ca_cert(&remote_url, args.token, args.ca_cert)?;
        if !client.is_loopback() && !client.has_token() {
            bail!(
                "refusing unauthenticated remote MCP bridge to non-loopback host `{}`: pass --token or set PUMICE_AGENT_TOKEN",
                client.authority()
            );
        }
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        serve_remote_io(&client, stdin, stdout).await?;
        return Ok(ExitCode::SUCCESS);
    }

    if args.auto_start_daemon
        && let Err(err) = ensure_daemon_running(&ctx.socket_path, None, None).await
    {
        eprintln!("pumice mcp: failed to auto-start pumiced: {err:#}");
    }

    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_io_with_profile(
        &ctx.socket_path,
        args.max_output_bytes,
        args.profile,
        stdin,
        stdout,
    )
    .await?;
    Ok(ExitCode::SUCCESS)
}

/// Run the JSON-RPC 2.0 MCP server loop over arbitrary async `reader` and `writer` streams
/// using [`McpProfile::Full`].
pub async fn serve_io<R, W>(
    socket_path: &Path,
    default_max_output_bytes: usize,
    reader: R,
    writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_io_with_profile(
        socket_path,
        default_max_output_bytes,
        McpProfile::Full,
        reader,
        writer,
    )
    .await
}

/// Run the JSON-RPC 2.0 MCP server loop over arbitrary async `reader` and `writer` streams with
/// an explicit [`McpProfile`].
pub async fn serve_io_with_profile<R, W>(
    socket_path: &Path,
    default_max_output_bytes: usize,
    profile: McpProfile,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let mut encoded = serde_json::to_vec(&msg)?;
            encoded.push(b'\n');
            writer.write_all(&encoded).await?;
            writer.flush().await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let cancels = Arc::new(CancelRegistry::default());
    let socket_owned: PathBuf = socket_path.to_path_buf();
    let mut handles = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .context("failed reading JSON-RPC frame from stdin")?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let _ = out_tx.send(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                ));
                continue;
            }
        };

        if let Some(ref ver) = req.jsonrpc
            && ver != "2.0"
        {
            if let Some(id) = req.id {
                let _ = out_tx.send(jsonrpc_error(
                    id,
                    -32600,
                    format!("invalid jsonrpc version: {ver}"),
                ));
            }
            continue;
        }

        // Notifications have no `id` and MUST NOT produce a JSON-RPC response.
        let Some(id) = req.id else {
            handle_notification(&req.method, &req.params, &cancels);
            continue;
        };

        match req.method.as_str() {
            "initialize" => {
                let negotiated = req
                    .params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let result = json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "pumice",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                });
                let _ = out_tx.send(jsonrpc_result(id, result));
            }
            "ping" => {
                let _ = out_tx.send(jsonrpc_result(id, json!({})));
            }
            "tools/list" => {
                let tools = match profile {
                    McpProfile::Full => tool_definitions(),
                    McpProfile::Agent => agent_tool_definitions(),
                };
                let result = json!({ "tools": tools });
                let _ = out_tx.send(jsonrpc_result(id, result));
            }
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let arguments = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                if tool_name.is_empty() {
                    let _ = out_tx.send(jsonrpc_error(
                        id,
                        -32602,
                        "tools/call missing required `name` parameter".to_string(),
                    ));
                    continue;
                }

                if profile == McpProfile::Agent && !is_agent_tool(&tool_name) {
                    let _ = out_tx.send(jsonrpc_error(
                        id,
                        -32601,
                        format!("unknown or disallowed tool for agent profile: {tool_name}"),
                    ));
                    continue;
                }

                let cancel_rx = cancels.register(&id);
                let cancels_clone = Arc::clone(&cancels);
                let out_clone = out_tx.clone();
                let sock = socket_owned.clone();

                let handle = tokio::spawn(async move {
                    let payload = match profile {
                        McpProfile::Full => {
                            dispatch_tool_call(
                                &sock,
                                &tool_name,
                                arguments,
                                default_max_output_bytes,
                                cancel_rx,
                            )
                            .await
                        }
                        McpProfile::Agent => {
                            dispatch_agent_tool_call(
                                &sock,
                                &tool_name,
                                arguments,
                                default_max_output_bytes,
                                cancel_rx,
                            )
                            .await
                        }
                    };
                    cancels_clone.remove(&id);

                    let response = match payload {
                        Ok(value) => {
                            let text =
                                serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
                            jsonrpc_result(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "structuredContent": value,
                                    "isError": false
                                }),
                            )
                        }
                        Err(err) => {
                            let err_obj = json!({ "error": format!("{err:#}") });
                            let text = serde_json::to_string(&err_obj)
                                .unwrap_or_else(|_| "{\"error\":\"internal error\"}".to_string());
                            jsonrpc_result(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "structuredContent": err_obj,
                                    "isError": true
                                }),
                            )
                        }
                    };
                    let _ = out_clone.send(response);
                });
                handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
                handles.push(handle);
            }
            other => {
                let _ = out_tx.send(jsonrpc_error(
                    id,
                    -32601,
                    format!("method not found: {other}"),
                ));
            }
        }
    }

    // Client closed stdin: cancel all in-flight RPCs so sandboxes return to READY cleanly.
    cancels.cancel_all();
    for handle in handles {
        let _ = handle.await;
    }

    drop(out_tx);
    writer_task.await.context("MCP stdout writer panicked")??;
    Ok(())
}

/// Forward newline-delimited JSON-RPC 2.0 frames from `reader` to a remote `POST /mcp`
/// endpoint and emit responses to `writer`, preserving strict stdout hygiene.
///
/// # Errors
/// Returns an error if the remote MCP endpoint URI cannot be built or `reader`/`writer` I/O fails.
pub async fn serve_remote_io<R, W>(
    client: &RemoteHttpClient,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mcp_uri = client.resolve_mcp_endpoint()?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let mut encoded = serde_json::to_vec(&msg)?;
            encoded.push(b'\n');
            writer.write_all(&encoded).await?;
            writer.flush().await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let mut handles = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .context("failed reading JSON-RPC frame from stdin")?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let raw_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let _ = out_tx.send(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                ));
                continue;
            }
        };

        let req_id = match raw_val.as_object() {
            Some(obj) => obj.get("id").cloned(),
            None => Some(Value::Null),
        };

        let payload_bytes = Bytes::from(trimmed.as_bytes().to_vec());
        let client_clone = client.clone();
        let uri_clone = mcp_uri.clone();
        let out_clone = out_tx.clone();

        let handle = tokio::spawn(async move {
            let resp = client_clone
                .send_raw(
                    Method::POST,
                    uri_clone,
                    Some("application/json"),
                    Some(payload_bytes),
                    DEFAULT_MAX_RESPONSE_BYTES,
                )
                .await;

            match resp {
                Ok(http_resp) if http_resp.status == StatusCode::ACCEPTED => {
                    // JSON-RPC notifications receive 202 Accepted and MUST emit nothing to stdout.
                    // If a request with an `id` unexpectedly received 202, emit an error so the caller does not hang.
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32603,
                            "remote MCP returned HTTP 202 Accepted for request expecting a response"
                                .to_owned(),
                        ));
                    }
                }
                Ok(http_resp)
                    if http_resp.status.is_success()
                        || (http_resp.status == StatusCode::BAD_REQUEST
                            && serde_json::from_slice::<Value>(&http_resp.body)
                                .ok()
                                .and_then(|v| v.get("jsonrpc").cloned())
                                .is_some()) =>
                {
                    match serde_json::from_slice::<Value>(&http_resp.body) {
                        Ok(json_msg) => {
                            if req_id.is_some() {
                                let _ = out_clone.send(json_msg);
                            } else {
                                eprintln!(
                                    "pumice mcp: ignoring unexpected body on notification response"
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "pumice mcp: remote gateway returned invalid JSON (HTTP {}): {err}",
                                http_resp.status
                            );
                            if let Some(id) = req_id {
                                let _ = out_clone.send(jsonrpc_error(
                                    id,
                                    -32603,
                                    format!("remote MCP returned invalid JSON: {err}"),
                                ));
                            }
                        }
                    }
                }
                Ok(http_resp)
                    if matches!(
                        http_resp.status,
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                    ) =>
                {
                    let detail = extract_gateway_error_detail(&http_resp.body);
                    eprintln!(
                        "pumice mcp: remote authentication/authorization failed (HTTP {}): {detail}",
                        http_resp.status
                    );
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32001,
                            format!(
                                "remote MCP authentication/authorization failed (HTTP {}): {detail}",
                                http_resp.status
                            ),
                        ));
                    }
                }
                Ok(http_resp) => {
                    let detail = extract_gateway_error_detail(&http_resp.body);
                    eprintln!(
                        "pumice mcp: remote gateway error (HTTP {}): {detail}",
                        http_resp.status
                    );
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32603,
                            format!(
                                "remote MCP gateway error (HTTP {}): {detail}",
                                http_resp.status
                            ),
                        ));
                    }
                }
                Err(err) => {
                    eprintln!("pumice mcp: remote request failed: {err:#}");
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32603,
                            format!("remote MCP request failed: {err:#}"),
                        ));
                    }
                }
            }
        });
        handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
        handles.push(handle);
    }

    for handle in handles {
        let _ = handle.await;
    }

    drop(out_tx);
    writer_task.await.context("MCP stdout writer panicked")??;
    Ok(())
}

fn handle_notification(method: &str, params: &Value, cancels: &CancelRegistry) {
    match method {
        "notifications/initialized" => {}
        "notifications/cancelled" => {
            if let Some(req_id) = params.get("requestId") {
                cancels.cancel(req_id);
            }
        }
        other => {
            eprintln!("pumice mcp: ignoring unknown notification '{other}'");
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

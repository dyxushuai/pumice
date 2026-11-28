#![allow(clippy::tests_outside_test_module)]

//! Additional HTTP/OpenAPI 3.1.0 gateway verification tests:
//! - Strict OpenAPI 3.1.0 `$ref`, `operationId`, parameter, and schema consistency checks
//! - Active persistent PTY session listing and HTTP `DELETE` (`?signal=15`) via gRPC `RunInteractive`
//! - JSON `null` handling for optional fields, URL-encoded workspace branch names, and non-dry-run
//!   `merge-back` over HTTP
//! - Early `--http-auth-token ""` rejection in `pumiced` before acquiring socket/lock

use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use hyper_util::rt::TokioIo;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::server::DaemonServer;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    PtyConfig, RunCommandRequest, RunInteractiveRequest, run_command_event, run_interactive_request,
};
use pumice_proto::wire::{
    ExecExit, ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

fn make_test_config(tmp: &TempDir) -> DaemonConfig {
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--assets-dir",
        assets.to_str().unwrap(),
        "--spare-pool-size",
        "0",
        "--disable-prewarm",
    ]);
    DaemonConfig::from_cli(cli)
}

struct HttpResp {
    status: u16,
    body: Vec<u8>,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "response status={} is not valid JSON ({err}): {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&data[..pos]).unwrap().trim();
        let len_hex = len_str.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(len_hex, 16).unwrap();
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    out
}

async fn send_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<Value>,
) -> HttpResp {
    let payload = json_body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(&payload).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing header terminator");
    let head_str = std::str::from_utf8(&raw[..sep]).unwrap();
    let mut lines = head_str.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }
    let body_raw = &raw[sep + 4..];
    let body = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    HttpResp { status, body }
}

async fn connect_channel(sock: &Path) -> Channel {
    let sock_path = sock.to_path_buf();
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let p = sock_path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(p).await?)) }
        }))
        .await
        .unwrap()
}

async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((frame, consumed)) = Frame::decode_stream(buf).unwrap() {
            buf.drain(..consumed);
            return Some(frame);
        }
        let n = conn.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn write_wire_frame(conn: &mut UnixStream, frame: Frame) {
    conn.write_all(&frame.encode().unwrap()).await.unwrap();
}

fn collect_refs(val: &Value, refs: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get("$ref") {
                refs.push(r.clone());
            }
            for v in map.values() {
                collect_refs(v, refs);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_refs(v, refs);
            }
        }
        _ => {}
    }
}

fn extract_path_template_params(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let close = after.find('}').expect("unclosed '{' in OpenAPI path");
        out.push(after[..close].to_string());
        rest = &after[close + 1..];
    }
    out
}

#[tokio::test]
async fn openapi_spec_has_valid_refs_unique_operations_and_path_parameters() {
    let tmp = TempDir::new().unwrap();
    let bound = DaemonServer::bind(make_test_config(&tmp)).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), mgr, None)
        .await
        .unwrap();
    let addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });
    let grpc_task = tokio::spawn(async move {
        bound
            .serve_with_shutdown(async {
                let _ = grpc_rx.await;
            })
            .await
            .unwrap();
    });

    let spec = send_json(addr, "GET", "/openapi.json", None, None)
        .await
        .json();
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["info"]["title"].is_string());
    assert!(spec["info"]["version"].is_string());

    let schemas = spec["components"]["schemas"].as_object().unwrap();
    let mut refs = Vec::new();
    collect_refs(&spec, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unexpected $ref format: {r}"));
        assert!(
            schemas.contains_key(name),
            "dangling OpenAPI $ref to missing schema: {r}"
        );
    }

    let paths = spec["paths"].as_object().unwrap();
    let mut op_ids = HashSet::new();
    for (path, item) in paths {
        let expected_path_params = extract_path_template_params(path);
        let item_obj = item.as_object().unwrap();
        assert!(!item_obj.is_empty(), "empty path item for {path}");
        for (method, op) in item_obj {
            let op_id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("missing operationId for {method} {path}"));
            assert!(
                op_ids.insert(op_id.to_string()),
                "duplicate operationId: {op_id}"
            );
            assert!(
                op["responses"].as_object().is_some_and(|r| !r.is_empty()),
                "missing responses for {method} {path}"
            );

            let mut declared_params = HashSet::new();
            let mut declared_path_params = HashSet::new();
            if let Some(params) = op.get("parameters").and_then(Value::as_array) {
                for p in params {
                    let pname = p["name"].as_str().unwrap();
                    let pin = p["in"].as_str().unwrap();
                    assert!(
                        declared_params.insert((pname.to_string(), pin.to_string())),
                        "duplicate parameter ({pname}, {pin}) in {method} {path}"
                    );
                    if pin == "path" {
                        assert_eq!(
                            p["required"],
                            Value::Bool(true),
                            "path param {pname} in {method} {path} must be required"
                        );
                        declared_path_params.insert(pname.to_string());
                    }
                }
            }
            for tpl_param in &expected_path_params {
                assert!(
                    declared_path_params.contains(tpl_param),
                    "path param {{{tpl_param}}} missing from parameters in {method} {path}"
                );
            }
        }
    }

    // /v1/healthz is exempt from auth and should not document 401.
    let healthz = &paths["/v1/healthz"]["get"];
    assert_eq!(healthz["security"], json!([]));
    assert!(healthz["responses"].get("401").is_none());

    // Parent checkpoint filter query param is documented on /v1/sandboxes.
    let list_sb_params = paths["/v1/sandboxes"]["get"]["parameters"]
        .as_array()
        .unwrap();
    assert!(
        list_sb_params
            .iter()
            .any(|p| p["name"] == "parent_checkpoint_id")
    );

    let _ = http_tx.send(());
    let _ = grpc_tx.send(());
    http_task.await.unwrap();
    grpc_task.await.unwrap();
}

#[tokio::test]
async fn active_pty_session_list_and_close_via_http_and_null_fields_and_merge_back() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp);
    let sock_path = cfg.socket_path.clone();

    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&mgr), None)
        .await
        .unwrap();
    let http_addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });
    let grpc_task = tokio::spawn(async move {
        bound
            .serve_with_shutdown(async {
                let _ = grpc_rx.await;
            })
            .await
            .unwrap();
    });

    // 1. Mock VirtioConsole guest for an interactive persistent PTY session.
    let ctrl_sock = tmp.path().join("ctrl-http-pty.sock");
    let console_listener = UnixListener::bind(&ctrl_sock).unwrap();
    let saw_cancel = Arc::new(tokio::sync::Notify::new());
    let saw_cancel_bg = Arc::clone(&saw_cancel);
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = console_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::ExecStart => {
                    let _ = ExecStart::decode(&frame.payload).unwrap();
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            ep,
                            req_id,
                            b"pty-online\n".to_vec(),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                MsgType::ExecStdin => {
                    let stdin = ExecStdin::decode(&frame.payload).unwrap();
                    if stdin.eof {
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::ExecStdout, FLAG_EOF, ep, req_id, vec![]).unwrap(),
                        )
                        .await;
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::ExecStderr, FLAG_EOF, ep, req_id, vec![]).unwrap(),
                        )
                        .await;
                        let exit = ExecExit {
                            exit_code: 0,
                            signal: 0,
                            status: ExecExitStatus::Exited,
                            duration_ms: 1,
                            error_message: String::new(),
                        };
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecExit,
                                FLAG_NONE,
                                ep,
                                req_id,
                                exit.encode().unwrap(),
                            )
                            .unwrap(),
                        )
                        .await;
                    }
                }
                MsgType::ExecCancel => {
                    saw_cancel_bg.notify_one();
                }
                _ => {}
            }
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-http-pty".into(), String::new(), None, Some(console))
        .unwrap();

    let mut grpc_client = SandboxServiceClient::new(connect_channel(&sock_path).await);
    let (in_tx, in_rx) = mpsc::channel(8);
    in_tx
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: "sb-http-pty".into(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    rows: 24,
                    cols: 80,
                    term: "xterm-256color".into(),
                    session_id: "sess-http-1".into(),
                    detach_on_disconnect: true,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut pty_out = grpc_client
        .run_interactive(ReceiverStream::new(in_rx))
        .await
        .unwrap()
        .into_inner();
    let first_ev = pty_out.next().await.unwrap().unwrap();
    assert!(matches!(
        first_ev.event,
        Some(run_command_event::Event::Stdout(ref b)) if b == b"pty-online\n"
    ));

    // List active PTY session over HTTP.
    let list_resp = send_json(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-http-pty/pty-sessions",
        None,
        None,
    )
    .await;
    assert_eq!(list_resp.status, 200);
    let list_json = list_resp.json();
    let sessions = list_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["session_id"], "sess-http-1");
    assert_eq!(sessions[0]["sandbox_id"], "sb-http-pty");
    assert_eq!(sessions[0]["state"], "ATTACHED");
    assert_eq!(sessions[0]["cols"], 80);
    assert_eq!(sessions[0]["rows"], 24);
    assert_eq!(sessions[0]["argv"], json!(["/bin/sh"]));

    // Close active PTY session over HTTP with ?signal=15.
    let close_resp = send_json(
        http_addr,
        "DELETE",
        "/v1/sandboxes/sb-http-pty/pty-sessions/sess-http-1?signal=15",
        None,
        None,
    )
    .await;
    assert_eq!(close_resp.status, 200);
    assert_eq!(
        close_resp.json(),
        json!({
            "sandbox_id": "sb-http-pty",
            "session_id": "sess-http-1",
            "closed": true
        })
    );
    tokio::time::timeout(Duration::from_secs(2), saw_cancel.notified())
        .await
        .expect("guest should receive ExecCancel when HTTP closes PTY session");

    let list_after = send_json(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-http-pty/pty-sessions",
        None,
        None,
    )
    .await;
    assert_eq!(list_after.status, 200);
    assert_eq!(list_after.json()["sessions"], json!([]));

    // 2. JSON `null` on optional request fields should not fail deserialization.
    let run_nulls = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-http-pty/run",
        None,
        Some(json!({
            "argv": [],
            "env": null,
            "cwd": null,
            "timeout_ms": null
        })),
    )
    .await;
    assert_eq!(run_nulls.status, 400);
    assert_eq!(run_nulls.json()["error"]["code"], "invalid_argument");
    assert!(
        run_nulls.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("argv"),
        "expected argv validation error, got {}",
        run_nulls.json()
    );

    let reload_nulls = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-http-pty/reload-secrets",
        None,
        Some(json!({ "secrets": null })),
    )
    .await;
    // Sandbox has no network enabled -> FailedPrecondition (412), not 400 JSON parse failure.
    assert_eq!(reload_nulls.status, 412);
    assert_eq!(reload_nulls.json()["error"]["code"], "failed_precondition");

    // 3. URL-encoded branch deletion + non-dry-run merge-back over HTTP.
    let base_ws = tmp.path().join("ws-base");
    let modified_ws = tmp.path().join("ws-mod");
    let target_host_dir = tmp.path().join("ws-target");
    fs::create_dir_all(&base_ws).unwrap();
    fs::create_dir_all(&modified_ws).unwrap();
    fs::create_dir_all(&target_host_dir).unwrap();
    fs::write(base_ws.join("app.txt"), "v1\n").unwrap();
    fs::write(target_host_dir.join("app.txt"), "v1\n").unwrap();
    fs::write(modified_ws.join("app.txt"), "v2-from-cas\n").unwrap();
    fs::write(modified_ws.join("added.txt"), "new-file\n").unwrap();

    assert_eq!(
        send_json(
            http_addr,
            "POST",
            "/v1/workspaces/snapshot",
            None,
            Some(json!({
                "host_path": base_ws.to_str().unwrap(),
                "branch": "base-branch",
                "message": "base",
                "author": null,
                "git_repo": null
            })),
        )
        .await
        .status,
        201
    );
    assert_eq!(
        send_json(
            http_addr,
            "POST",
            "/v1/workspaces/snapshot",
            None,
            Some(json!({
                "host_path": modified_ws.to_str().unwrap(),
                "branch": "feature/encoded-slash",
                "message": "mod"
            })),
        )
        .await
        .status,
        201
    );

    let merge_applied = send_json(
        http_addr,
        "POST",
        "/v1/workspaces/merge-back",
        None,
        Some(json!({
            "base_ref": "base-branch",
            "target_ref": "feature/encoded-slash",
            "host_dir": target_host_dir.to_str().unwrap(),
            "dry_run": false,
            "drift_policy": "FAIL_ON_CONFLICT",
            "git_mode": "NONE"
        })),
    )
    .await;
    assert_eq!(
        merge_applied.status,
        200,
        "{}",
        String::from_utf8_lossy(&merge_applied.body)
    );
    let merge_json = merge_applied.json();
    assert_eq!(merge_json["applied"], true);
    assert_eq!(merge_json["dry_run"], false);
    assert_eq!(
        fs::read_to_string(target_host_dir.join("app.txt")).unwrap(),
        "v2-from-cas\n"
    );
    assert_eq!(
        fs::read_to_string(target_host_dir.join("added.txt")).unwrap(),
        "new-file\n"
    );

    // Percent-encoded slash `%2F` in branch path parameter resolves cleanly.
    let del_encoded = send_json(
        http_addr,
        "DELETE",
        "/v1/workspaces/branches/feature%2Fencoded-slash",
        None,
        None,
    )
    .await;
    assert_eq!(del_encoded.status, 200);
    assert_eq!(del_encoded.json(), json!({ "deleted": true }));

    mock_guest.abort();
    let _ = http_tx.send(());
    let _ = grpc_tx.send(());
    http_task.await.unwrap();
    grpc_task.await.unwrap();
}

#[test]
fn pumiced_binary_rejects_empty_http_auth_token_before_binding_socket() {
    let bin = env!("CARGO_BIN_EXE_pumiced");
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");

    let out = std::process::Command::new(bin)
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--assets-dir",
            assets.to_str().unwrap(),
            "--http-addr",
            "127.0.0.1:0",
            "--http-auth-token",
            "",
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ])
        .output()
        .unwrap();

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("empty"),
        "expected empty token error in stderr, got: {stderr}"
    );
    assert!(
        !sock.exists(),
        "socket should not be created when --http-auth-token validation fails"
    );
}

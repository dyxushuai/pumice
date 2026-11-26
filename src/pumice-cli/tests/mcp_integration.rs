//! Stdio JSON-RPC 2.0 MCP server integration tests (`pumice mcp`).
//!
//! Verifies strict stdout hygiene (zero non-JSON-RPC bytes on stdout), protocol handshake,
//! tool listing, output truncation, timeout & cancellation propagation, and the full MVP 1
//! dogfood workflow (`create -> cp in -> checkpoint -> fork -> run -> rollback -> retry -> cp out -> rm`).

#![allow(clippy::tests_outside_test_module)]

mod common;

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use common::MockServer;

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

struct McpHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_lines: tokio::io::Lines<BufReader<ChildStdout>>,
    stderr: tokio::process::ChildStderr,
}

impl McpHarness {
    fn spawn(socket: &Path) -> Self {
        let mut child = Command::new(pumice_bin())
            .arg("--socket")
            .arg(socket)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pumice mcp");

        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();

        Self {
            child,
            stdin: Some(stdin),
            stdout_lines: BufReader::new(stdout).lines(),
            stderr,
        }
    }

    async fn send(&mut self, msg: &Value) {
        let mut line = serde_json::to_string(msg).unwrap();
        line.push('\n');
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let raw = self
            .stdout_lines
            .next_line()
            .await
            .expect("read stdout line")
            .expect("unexpected EOF on MCP stdout");
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("MCP stdout contamination! non-JSON line `{raw}`: {e}"));
        assert_eq!(
            parsed["jsonrpc"], "2.0",
            "every stdout line must be a JSON-RPC 2.0 frame: {raw}"
        );
        parsed
    }

    async fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .await;
        let resp = self.recv().await;
        assert_eq!(resp["id"], id);
        assert!(resp.get("error").is_none(), "unexpected RPC error: {resp}");
        assert_eq!(
            resp["result"]["isError"], false,
            "tool `{name}` returned isError=true: {resp}"
        );
        resp["result"]["structuredContent"].clone()
    }

    async fn finish_and_check_clean(mut self) -> String {
        // Close stdin so server exits cleanly.
        self.stdin.take();
        // Verify ZERO trailing non-JSON lines appear before EOF.
        assert!(
            self.stdout_lines.next_line().await.unwrap().is_none(),
            "unexpected extra stdout output after closing stdin"
        );
        let status = self.child.wait().await.expect("wait pumice mcp");
        assert!(status.success(), "pumice mcp exited non-zero: {status}");
        let mut stderr_buf = String::new();
        self.stderr.read_to_string(&mut stderr_buf).await.unwrap();
        stderr_buf
    }
}

#[tokio::test]
async fn mcp_handshake_tools_list_and_strict_stdout_hygiene() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    // 1. initialize
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-harness", "version": "1.0" }
        }
    }))
    .await;
    let init = mcp.recv().await;
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "pumice");

    // 2. notifications/initialized + unknown notification (must emit ZERO stdout responses, diagnostic on stderr)
    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .await;
    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/unknown_test_notice" }))
        .await;

    // 3. ping (proves notifications produced no stdout frames before ping's response)
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .await;
    let ping = mcp.recv().await;
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    // 4. tools/list must advertise all 12 core MVP 1 tools + sandbox_capabilities
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .await;
    let listed = mcp.recv().await;
    assert_eq!(listed["id"], 3);
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in [
        "sandbox_capabilities",
        "sandbox_create",
        "sandbox_list",
        "sandbox_get",
        "sandbox_run",
        "sandbox_copy_to",
        "sandbox_copy_from",
        "sandbox_remove",
        "checkpoint_create",
        "checkpoint_list",
        "checkpoint_remove",
        "sandbox_fork",
        "sandbox_rollback",
    ] {
        assert!(names.contains(expected), "missing MCP tool `{expected}`");
    }

    // 5. sandbox_capabilities tool call
    let caps = mcp.call_tool(4, "sandbox_capabilities", json!({})).await;
    assert_eq!(caps["daemon_version"], "0.1.0-mock");
    assert_eq!(caps["capabilities"]["in_place_rollback"], true);

    // 6. Unknown method returns JSON-RPC error frame (not stdout junk)
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 5, "method": "no/such/method" }))
        .await;
    let err_resp = mcp.recv().await;
    assert_eq!(err_resp["id"], 5);
    assert_eq!(err_resp["error"]["code"], -32601);

    let stderr = mcp.finish_and_check_clean().await;
    assert!(
        stderr.contains("unknown_test_notice"),
        "expected diagnostic on stderr, got: {stderr}"
    );
}

#[tokio::test]
async fn mcp_truncation_timeout_and_cancellation_propagation() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    let created = mcp
        .call_tool(1, "sandbox_create", json!({ "name": "limits-test" }))
        .await;
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

    // 1. Output truncation (> 80 KiB with default 64 KiB cap)
    let big = mcp
        .call_tool(
            2,
            "sandbox_run",
            json!({
                "sandbox_id": sb_id,
                "argv": ["big-output", "81920"]
            }),
        )
        .await;
    assert_eq!(big["exit_code"], 0);
    assert_eq!(big["truncated"], true);
    assert_eq!(big["stdout_truncated"], true);
    assert_eq!(big["stderr_truncated"], true);
    assert_eq!(big["stdout_total_bytes"], 81_920);
    assert_eq!(big["stderr_total_bytes"], 81_920);
    let stdout_str = big["stdout"].as_str().unwrap();
    assert!(stdout_str.starts_with("HEADOUT:"));
    assert!(stdout_str.ends_with(":TAILOUT"));
    assert!(stdout_str.contains("truncated"));

    // 2a. Zero timeout must be rejected to match schema (`minimum: 1`)
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "sandbox_run",
            "arguments": {
                "sandbox_id": sb_id,
                "argv": ["echo", "nope"],
                "timeout_ms": 0
            }
        }
    }))
    .await;
    let zero_timeout_resp = mcp.recv().await;
    assert_eq!(zero_timeout_resp["id"], 30);
    assert_eq!(zero_timeout_resp["result"]["isError"], true);
    assert!(
        zero_timeout_resp["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("timeout_ms")
    );

    // 2. Timeout propagation (`timeout_ms: 120` on 10s sleep)
    let timed = mcp
        .call_tool(
            3,
            "sandbox_run",
            json!({
                "sandbox_id": sb_id,
                "argv": ["sleep", "10000"],
                "timeout_ms": 120
            }),
        )
        .await;
    assert_eq!(timed["status"], "TIMED_OUT");
    assert_eq!(timed["exit_code"], 124);
    server.state.wait_for_cancelled().await;
    let cancels_after_timeout = server.state.cancelled_runs.load(Ordering::SeqCst);
    assert!(cancels_after_timeout >= 1);

    // 3. Explicit MCP `notifications/cancelled` propagation
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "sandbox_run",
            "arguments": {
                "sandbox_id": sb_id,
                "argv": ["sleep", "15000"],
                "timeout_ms": 30000
            }
        }
    }))
    .await;

    server.state.wait_for_active_run().await;
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 4, "reason": "user aborted" }
    }))
    .await;

    let cancelled_resp = mcp.recv().await;
    assert_eq!(cancelled_resp["id"], 4);
    let cancel_sc = &cancelled_resp["result"]["structuredContent"];
    assert_eq!(cancel_sc["status"], "CANCELLED");
    assert_eq!(cancel_sc["exit_code"], 130);

    // Wait briefly for server to observe the second stream drop.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while server.state.cancelled_runs.load(Ordering::SeqCst) <= cancels_after_timeout {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mock server did not observe cancellation from notifications/cancelled"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let _ = mcp.finish_and_check_clean().await;
}

#[tokio::test]
async fn mcp_full_dogfood_workflow_end_to_end() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let mut mcp = McpHarness::spawn(&server.socket_path);

    // Step 1: create base sandbox
    let base = mcp
        .call_tool(
            1,
            "sandbox_create",
            json!({ "name": "dogfood-base", "vcpus": 2, "mem_mib": 256, "cold": true }),
        )
        .await;
    let base_id = base["sandbox"]["id"].as_str().unwrap().to_string();

    // Step 2: copy baseline seed file into base sandbox
    let seed_host = tmp.path().join("seed.txt");
    fs::write(&seed_host, b"baseline-v1").unwrap();
    let up = mcp
        .call_tool(
            2,
            "sandbox_copy_to",
            json!({
                "sandbox_id": base_id,
                "host_path": seed_host.to_str().unwrap(),
                "guest_path": "/workspace/seed.txt"
            }),
        )
        .await;
    assert_eq!(up["bytes_transferred"], 11);

    // Step 3: capture warm baseline checkpoint C0
    let ckpt = mcp
        .call_tool(
            3,
            "checkpoint_create",
            json!({ "sandbox_id": base_id, "name": "baseline-c0" }),
        )
        .await;
    let ckpt_id = ckpt["checkpoint"]["id"].as_str().unwrap().to_string();

    // Verify checkpoint_list sees it
    let ckpt_list = mcp
        .call_tool(4, "checkpoint_list", json!({ "sandbox_id": base_id }))
        .await;
    assert_eq!(ckpt_list["checkpoints"].as_array().unwrap().len(), 1);

    // Step 4: fork isolated worker sandbox from C0
    let forked = mcp
        .call_tool(
            5,
            "sandbox_fork",
            json!({ "checkpoint_id": ckpt_id, "name": "worker-fork" }),
        )
        .await;
    let fork_id = forked["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(forked["sandbox"]["epoch_id"], 1);

    // Verify sandbox_list & sandbox_get
    let sb_list = mcp
        .call_tool(
            6,
            "sandbox_list",
            json!({ "parent_checkpoint_id": ckpt_id }),
        )
        .await;
    assert_eq!(sb_list["sandboxes"].as_array().unwrap().len(), 1);
    let sb_get = mcp
        .call_tool(7, "sandbox_get", json!({ "sandbox_id": fork_id }))
        .await;
    assert_eq!(sb_get["id"], fork_id);

    // Step 5: run mutating attempt #1 (writes dirty file that should disappear on rollback)
    let mutate = mcp
        .call_tool(
            8,
            "sandbox_run",
            json!({
                "sandbox_id": fork_id,
                "argv": ["write-file", "/workspace/dirty.txt", "bad-attempt"]
            }),
        )
        .await;
    assert_eq!(mutate["exit_code"], 0);

    // Confirm dirty file exists before rollback
    let check_dirty = mcp
        .call_tool(
            9,
            "sandbox_run",
            json!({ "sandbox_id": fork_id, "argv": ["read-file", "/workspace/dirty.txt"] }),
        )
        .await;
    assert_eq!(check_dirty["exit_code"], 0);
    assert_eq!(check_dirty["stdout"], "bad-attempt");

    // Step 6: in-place rollback back to C0
    let rb = mcp
        .call_tool(10, "sandbox_rollback", json!({ "sandbox_id": fork_id }))
        .await;
    assert_eq!(rb["epoch_id"], 2);
    assert_eq!(rb["dirty_pages_discarded"], 128);

    // Step 7: retry after rollback — dirty file is gone, baseline seed file is intact!
    let verify_wiped = mcp
        .call_tool(
            11,
            "sandbox_run",
            json!({ "sandbox_id": fork_id, "argv": ["read-file", "/workspace/dirty.txt"] }),
        )
        .await;
    assert_eq!(verify_wiped["exit_code"], 1);

    let write_good = mcp
        .call_tool(
            12,
            "sandbox_run",
            json!({
                "sandbox_id": fork_id,
                "argv": ["write-file", "/workspace/result.txt", "retry-succeeded"]
            }),
        )
        .await;
    assert_eq!(write_good["exit_code"], 0);

    // Step 8: copy out both baseline seed and retry result back to host
    let out_result = tmp.path().join("result.txt");
    let dl = mcp
        .call_tool(
            13,
            "sandbox_copy_from",
            json!({
                "sandbox_id": fork_id,
                "guest_path": "/workspace/result.txt",
                "host_path": out_result.to_str().unwrap()
            }),
        )
        .await;
    assert_eq!(dl["direction"], "from_sandbox");
    assert_eq!(fs::read_to_string(&out_result).unwrap(), "retry-succeeded");

    let out_seed = tmp.path().join("seed_out.txt");
    let _ = mcp
        .call_tool(
            14,
            "sandbox_copy_from",
            json!({
                "sandbox_id": fork_id,
                "guest_path": "/workspace/seed.txt",
                "host_path": out_seed.to_str().unwrap()
            }),
        )
        .await;
    assert_eq!(fs::read_to_string(&out_seed).unwrap(), "baseline-v1");

    // Step 9: clean up sandboxes and checkpoint
    let rm_fork = mcp
        .call_tool(15, "sandbox_remove", json!({ "sandbox_id": fork_id }))
        .await;
    assert_eq!(rm_fork["removed"], true);

    let rm_ckpt = mcp
        .call_tool(16, "checkpoint_remove", json!({ "checkpoint_id": ckpt_id }))
        .await;
    assert_eq!(rm_ckpt["removed"], true);

    let rm_base = mcp
        .call_tool(
            17,
            "sandbox_remove",
            json!({ "sandbox_id": base_id, "force": true }),
        )
        .await;
    assert_eq!(rm_base["removed"], true);

    let _ = mcp.finish_and_check_clean().await;
}

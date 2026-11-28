#![allow(clippy::tests_outside_test_module)]

//! End-to-end CLI integration tests for Path B-3:
//! - `pumice sandbox create` / `fork` network, secret-placeholder, and workspace flags
//! - `pumice workspace` subcommands against a real in-process `pumiced` UDS gRPC server.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use clap::Parser;
use common::MockServer;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::server::DaemonServer;
use serde_json::Value;
use tempfile::TempDir;
use tokio::process::Command;

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

async fn run_pumice(socket: &Path, args: &[&str]) -> std::process::Output {
    Command::new(pumice_bin())
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .await
        .expect("spawn pumice binary")
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
async fn cli_sandbox_create_and_fork_network_secret_and_workspace_flags() {
    let server = MockServer::start().await;

    // 1. Reject inline secret literals on CLI before contacting daemon.
    let bad_secret = run_pumice(
        &server.socket_path,
        &[
            "sandbox",
            "create",
            "--secret",
            "OPENAI_API_KEY=sk-raw-secret-literal@api.openai.com",
        ],
    )
    .await;
    assert!(!bad_secret.status.success());
    let stderr = String::from_utf8_lossy(&bad_secret.stderr);
    assert!(
        stderr.contains("env:") && stderr.contains("file:"),
        "unexpected stderr: {stderr}"
    );

    // 2. Create sandbox with `--allow-host`, `--secret`, and `--workspace-branch` (`--json`).
    let out = run_pumice(
        &server.socket_path,
        &[
            "--json",
            "sandbox",
            "create",
            "--name",
            "agent-net",
            "--allow-host",
            "api.openai.com:443",
            "--secret",
            "OPENAI_API_KEY=file:/run/secrets/openai.key@api.openai.com",
            "--workspace-branch",
            "main",
            "--workspace-mount",
            "/workspace",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let created: Value = serde_json::from_slice(&out.stdout).unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["sandbox"]["network"]["enabled"], true);
    assert_eq!(
        created["sandbox"]["network"]["allowed_hosts"],
        serde_json::json!(["api.openai.com:443"])
    );
    assert_eq!(
        created["sandbox"]["network"]["secret_names"],
        serde_json::json!(["OPENAI_API_KEY"])
    );
    assert!(
        created["sandbox"]["network"]["secret_placeholders"]["OPENAI_API_KEY"]
            .as_str()
            .unwrap()
            .starts_with("pumice_secret_")
    );
    assert_eq!(created["sandbox"]["workspace"]["branch"], "main");
    assert_eq!(created["sandbox"]["workspace"]["mount_path"], "/workspace");

    // 3. Human-readable `sandbox get` shows proxy URL, allowlist, secrets, and workspace.
    let get_out = run_pumice(&server.socket_path, &["sandbox", "get", &sb_id]).await;
    assert!(get_out.status.success());
    let get_text = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_text.contains("Proxy URL:"), "get_text: {get_text}");
    assert!(
        get_text.contains("api.openai.com:443"),
        "get_text: {get_text}"
    );
    assert!(get_text.contains("OPENAI_API_KEY"), "get_text: {get_text}");
    assert!(get_text.contains("Workspace:"), "get_text: {get_text}");

    // 4. Capture checkpoint and fork with default-deny `--network --deny-connect`.
    let cp_out = run_pumice(
        &server.socket_path,
        &["--json", "checkpoint", "create", &sb_id, "--name", "base"],
    )
    .await;
    assert!(cp_out.status.success());
    let cp_json: Value = serde_json::from_slice(&cp_out.stdout).unwrap();
    let cp_id = cp_json["checkpoint"]["id"].as_str().unwrap();

    let fork_out = run_pumice(
        &server.socket_path,
        &[
            "--json",
            "sandbox",
            "fork",
            cp_id,
            "--name",
            "forked-net",
            "--network",
            "--deny-connect",
            "--secret",
            "GITHUB_TOKEN=env:HOST_GH_TOKEN@api.github.com;body",
        ],
    )
    .await;
    assert!(
        fork_out.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
    let forked: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    assert_eq!(forked["sandbox"]["network"]["enabled"], true);
    assert_eq!(forked["sandbox"]["network"]["deny_connect"], true);
    assert_eq!(
        forked["sandbox"]["network"]["secret_names"],
        serde_json::json!(["GITHUB_TOKEN"])
    );
}

#[tokio::test]
async fn cli_workspace_subcommands_end_to_end_against_real_pumiced() {
    let tmp = TempDir::new().unwrap();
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
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();

    // Prepare a real host Git repo.
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &["init", "-b", "main"]);
    run_git(&repo_dir, &["config", "user.name", "CLI Tester"]);
    run_git(&repo_dir, &["config", "user.email", "cli@example.com"]);
    fs::write(
        repo_dir.join("main.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "init"]);

    // 1. `pumice --json workspace snapshot <repo> --branch main --git`
    let snap_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "snapshot",
            repo_dir.to_str().unwrap(),
            "--branch",
            "main",
            "--message",
            "base",
            "--git",
        ],
    )
    .await;
    assert!(
        snap_out.status.success(),
        "snapshot failed: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap: Value = serde_json::from_slice(&snap_out.stdout).unwrap();
    assert_eq!(snap["branch"], "main");
    assert_eq!(snap["file_count"], 1);
    assert_eq!(snap["git_branch"], "main");
    assert_eq!(snap["git_is_clean"], true);

    // 2. `pumice --json workspace fork main agent-branch`
    let fork_out = run_pumice(
        &sock,
        &["--json", "workspace", "fork", "main", "agent-branch"],
    )
    .await;
    assert!(
        fork_out.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&fork_out.stderr)
    );
    let forked: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    assert_eq!(forked["name"], "agent-branch");

    // 3. `pumice workspace branches` (human) & `pumice --json workspace ls`
    let ls_out = run_pumice(&sock, &["--json", "workspace", "ls"]).await;
    assert!(ls_out.status.success());
    let branches: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    assert_eq!(branches.as_array().unwrap().len(), 2);

    // 4. Snapshot a second candidate directory onto `agent-branch` to create a diff.
    let edited_dir = tmp.path().join("edited");
    fs::create_dir_all(&edited_dir).unwrap();
    fs::write(
        edited_dir.join("main.rs"),
        "fn main() { println!(\"v2\"); }\n",
    )
    .unwrap();
    fs::write(edited_dir.join("lib.rs"), "pub fn helper() -> u32 { 7 }\n").unwrap();

    let snap2 = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "snapshot",
            edited_dir.to_str().unwrap(),
            "--branch",
            "agent-branch",
            "--message",
            "add helper",
        ],
    )
    .await;
    assert!(snap2.status.success());

    // 5. `pumice --json workspace diff main agent-branch --patch`
    let diff_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "diff",
            "main",
            "agent-branch",
            "--patch",
        ],
    )
    .await;
    assert!(diff_out.status.success());
    let diff: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff["stats"]["added"], 1);
    assert_eq!(diff["stats"]["modified"], 1);
    let patch = diff["unified_patch"].as_str().unwrap();
    assert!(patch.contains("v2"), "patch: {patch}");
    assert!(patch.contains("lib.rs"), "patch: {patch}");

    // 6. `pumice --json workspace merge-back --base main --target agent-branch --host-dir <repo>
    //    --dry-run`
    let dry_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "merge-back",
            "--base",
            "main",
            "--target",
            "agent-branch",
            "--host-dir",
            repo_dir.to_str().unwrap(),
            "--dry-run",
        ],
    )
    .await;
    assert!(dry_out.status.success());
    let dry: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["applied"], false);

    // 7. Merge back into a brand-new isolated Git branch via CLI!
    let mb_out = run_pumice(
        &sock,
        &[
            "--json",
            "workspace",
            "merge-back",
            "--base",
            "main",
            "--target",
            "agent-branch",
            "--host-dir",
            repo_dir.to_str().unwrap(),
            "--git-mode",
            "new-branch",
            "--git-branch",
            "pumice/cli-review",
            "--message",
            "agent changes via cli",
        ],
    )
    .await;
    assert!(
        mb_out.status.success(),
        "merge-back failed: {}",
        String::from_utf8_lossy(&mb_out.stderr)
    );
    let mb: Value = serde_json::from_slice(&mb_out.stdout).unwrap();
    assert_eq!(mb["applied"], true);
    assert_eq!(mb["git_branch"], "pumice/cli-review");
    assert_eq!(mb["git_commit_oid"].as_str().unwrap().len(), 40);
    assert_eq!(
        run_git(&repo_dir, &["show", "pumice/cli-review:lib.rs"]),
        "pub fn helper() -> u32 { 7 }\n"
    );

    // Verify human-readable `workspace branches` and `workspace diff` succeed cleanly too.
    let human_ls = run_pumice(&sock, &["workspace", "branches"]).await;
    assert!(human_ls.status.success());
    let human_ls_text = String::from_utf8_lossy(&human_ls.stdout);
    assert!(human_ls_text.contains("main") && human_ls_text.contains("agent-branch"));

    let human_diff = run_pumice(&sock, &["workspace", "diff", "main", "agent-branch"]).await;
    assert!(human_diff.status.success());
    let human_diff_text = String::from_utf8_lossy(&human_diff.stdout);
    assert!(
        human_diff_text.contains("A lib.rs"),
        "diff: {human_diff_text}"
    );
    assert!(
        human_diff_text.contains("M main.rs"),
        "diff: {human_diff_text}"
    );

    // Verify `--git-mode new-branch` without `--git-branch` fails cleanly at CLI validation.
    let bad_mb = run_pumice(
        &sock,
        &[
            "workspace",
            "merge-back",
            "--base",
            "main",
            "--target",
            "agent-branch",
            "--host-dir",
            repo_dir.to_str().unwrap(),
            "--git-mode",
            "new-branch",
        ],
    )
    .await;
    assert!(!bad_mb.status.success());

    // 8. Delete CAS branch `agent-branch` via CLI.
    let rm_out = run_pumice(&sock, &["--json", "workspace", "rm", "agent-branch"]).await;
    assert!(rm_out.status.success());
    let rm_json: Value = serde_json::from_slice(&rm_out.stdout).unwrap();
    assert_eq!(rm_json["branch"], "agent-branch");
    assert_eq!(rm_json["deleted"], true);

    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
}

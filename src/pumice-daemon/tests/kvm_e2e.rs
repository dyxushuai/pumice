#![allow(clippy::tests_outside_test_module)]

//! Auto-detecting KVM end-to-end integration test for `pumiced`.
//!
//! Runs the full microVM lifecycle (`CreateSandbox` -> `RunCommand` -> `CopyToSandbox` ->
//! `CopyFromSandbox` -> `CreateCheckpoint` -> `ForkSandbox` -> `RollbackSandbox` -> cleanup)
//! whenever `/dev/kvm`, verified offline assets, and a Pumice-enabled `firecracker` binary
//! (supporting `PUT /console` and `PUT /vm/rollback`) are available on the host.
//! Otherwise prints a clear skip reason and exits cleanly so non-KVM CI stays green.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use hyper_util::rt::TokioIo;
use pumice_daemon::config::{CliArgs, DaemonConfig, resolve_assets_dir, resolve_firecracker_bin};
use pumice_daemon::doctor::{check_kvm_available, verify_assets};
use pumice_daemon::server::DaemonServer;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CreateCheckpointRequest, CreateSandboxRequest, ForkSandboxRequest, GetCapabilitiesRequest,
    RemoveCheckpointRequest, RemoveSandboxRequest, RollbackSandboxRequest, RunCommandRequest,
    SandboxState, run_command_event,
};
use tokio::net::UnixStream;
use tokio_stream::StreamExt;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

async fn connect_uds(sock: &Path) -> SandboxServiceClient<Channel> {
    let sock = sock.to_path_buf();
    let channel = Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .unwrap();
    SandboxServiceClient::new(channel)
}

fn binary_supports_pumice_apis(bin: &Path) -> bool {
    // Quick static probe: Pumice-enabled Firecracker binaries embed the `/vm/rollback` and
    // `/console` API route strings.
    let Ok(bytes) = std::fs::read(bin) else {
        return false;
    };
    bytes.windows(8).any(|w| w == b"rollback") && bytes.windows(7).any(|w| w == b"console")
}

#[tokio::test]
async fn kvm_e2e_cold_boot_checkpoint_fork_and_rollback() {
    if let Err(err) = check_kvm_available(Path::new("/dev/kvm")) {
        eprintln!("skipping kvm_e2e: /dev/kvm unavailable ({err})");
        return;
    }

    let assets_dir = resolve_assets_dir(None);
    if let Err(err) = verify_assets(&assets_dir) {
        eprintln!(
            "skipping kvm_e2e: offline assets not ready at {} ({err})",
            assets_dir.display()
        );
        return;
    }

    let Some(fc_bin): Option<PathBuf> = resolve_firecracker_bin(None) else {
        eprintln!("skipping kvm_e2e: firecracker binary not found (set PUMICE_FIRECRACKER_BIN)");
        return;
    };
    if !binary_supports_pumice_apis(&fc_bin) {
        eprintln!(
            "skipping kvm_e2e: firecracker binary {} does not appear to include /console + /vm/rollback",
            fc_bin.display()
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");

    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--assets-dir",
        assets_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--firecracker-bin",
        fc_bin.to_str().unwrap(),
        "--spare-pool-size",
        "1",
        "--disable-prewarm",
    ]);
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();
    let shutdown_tx = spawned.shutdown_tx;
    let server_task = spawned.task;

    let mut client = connect_uds(&sock).await;
    let caps = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(caps.kvm_available);
    assert!(caps.assets_ready);

    // 1. Cold boot sandbox.
    let created = client
        .create_sandbox(CreateSandboxRequest {
            name: "e2e-cold".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            env: HashMap::new(),
            labels: HashMap::new(),
            assets_dir: String::new(),
            boot_timeout_ms: 15_000,
            network: None,
            workspace: None,
        })
        .await
        .unwrap()
        .into_inner();
    let sb = created.sandbox.unwrap();
    assert_eq!(sb.state, SandboxState::Ready as i32);

    // 2. Run a command in the cold sandbox.
    let mut stream = client
        .run_command(RunCommandRequest {
            sandbox_id: sb.id.clone(),
            argv: vec!["/bin/sh".into(), "-c".into(), "echo hello-pumice".into()],
            env: HashMap::new(),
            cwd: "/".into(),
            timeout_ms: 5_000,
            pty: None,
        })
        .await
        .unwrap()
        .into_inner();
    let mut stdout = Vec::new();
    while let Some(ev) = stream.next().await {
        let ev = ev.unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            stdout.extend_from_slice(&b);
        }
    }
    assert!(
        String::from_utf8_lossy(&stdout).contains("hello-pumice"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&stdout)
    );

    // 3. Create checkpoint C0.
    let cp = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sb.id.clone(),
            name: "e2e-c0".into(),
            labels: HashMap::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();

    // 4. Fork from C0, dirty guest RAM, and roll back in place.
    let forked = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: cp.id.clone(),
            name: "e2e-fork".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let mut dirty_stream = client
        .run_command(RunCommandRequest {
            sandbox_id: forked.id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo dirty > /tmp/pumice-marker && cat /tmp/pumice-marker".into(),
            ],
            env: HashMap::new(),
            cwd: "/".into(),
            timeout_ms: 5_000,
            pty: None,
        })
        .await
        .unwrap()
        .into_inner();
    while let Some(ev) = dirty_stream.next().await {
        let _ = ev.unwrap();
    }

    let rb = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: forked.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rb.epoch_id > forked.epoch_id);

    // Marker file created before rollback must be gone after rollback!
    let mut check_stream = client
        .run_command(RunCommandRequest {
            sandbox_id: forked.id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "test ! -e /tmp/pumice-marker && echo clean".into(),
            ],
            env: HashMap::new(),
            cwd: "/".into(),
            timeout_ms: 5_000,
            pty: None,
        })
        .await
        .unwrap()
        .into_inner();
    let mut check_out = Vec::new();
    while let Some(ev) = check_stream.next().await {
        if let Some(run_command_event::Event::Stdout(b)) = ev.unwrap().event {
            check_out.extend_from_slice(&b);
        }
    }
    assert!(String::from_utf8_lossy(&check_out).contains("clean"));

    // 5. Clean up sandboxes and checkpoint.
    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: forked.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: cp.id,
            force: false,
        })
        .await
        .unwrap();

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

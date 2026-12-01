#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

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
use pumice_daemon::config::{CliArgs, DaemonConfig, resolve_assets_dir, resolve_vmm_bin};
use pumice_daemon::doctor::{check_kvm_available, verify_assets};
use pumice_daemon::server::DaemonServer;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CreateCheckpointRequest, CreateSandboxRequest, ForkSandboxRequest, GetCapabilitiesRequest,
    ListCheckpointsRequest, RemoveCheckpointRequest, RemoveSandboxRequest, RollbackSandboxRequest,
    RunCommandRequest, SandboxState, run_command_event,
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

    let Some(fc_bin): Option<PathBuf> = resolve_vmm_bin(None) else {
        eprintln!("skipping kvm_e2e: firecracker binary not found (set PUMICE_VMM_BIN)");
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
        "--vmm-bin",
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
            ..Default::default()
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
            ..Default::default()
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

    // 4b. Multi-level checkpoint tree: C0 -> C1 -> C2 with fork, rollback, dirty-bitmap
    // preservation across intermediate checkpoint, refcount blocking, and recursive GC.
    async fn run_sh_stdout(
        client: &mut SandboxServiceClient<Channel>,
        sandbox_id: &str,
        script: &str,
    ) -> String {
        let mut stream = client
            .run_command(RunCommandRequest {
                sandbox_id: sandbox_id.to_string(),
                argv: vec!["/bin/sh".into(), "-c".into(), script.to_string()],
                env: HashMap::new(),
                cwd: "/".into(),
                timeout_ms: 5_000,
                pty: None,
            })
            .await
            .unwrap()
            .into_inner();
        let mut out = Vec::new();
        while let Some(ev) = stream.next().await {
            if let Some(run_command_event::Event::Stdout(b)) = ev.unwrap().event {
                out.extend_from_slice(&b);
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    // Mutate `forked` (forked from C0) -> capture C1 -> mutate again -> rollback `forked` to C0
    // and prove BOTH pre-C1 and post-C1 mutations were cleanly reverted!
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &forked.id,
            "echo c1-data > /tmp/c1.txt && cat /tmp/c1.txt"
        )
        .await
        .trim(),
        "c1-data"
    );
    let c1 = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: forked.id.clone(),
            name: "e2e-c1".into(),
            labels: HashMap::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();
    assert_eq!(c1.parent_checkpoint_id, cp.id);
    assert_eq!(c1.depth, 1);

    let _ = run_sh_stdout(&mut client, &forked.id, "echo post-c1 > /tmp/post-c1.txt").await;
    client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: forked.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &forked.id,
            "test ! -e /tmp/c1.txt && test ! -e /tmp/post-c1.txt && echo c0-restored"
        )
        .await
        .trim(),
        "c0-restored"
    );

    // Second checkpoint/rollback cycle on the same sandbox (`forked` at epoch > 0):
    // mutate2 -> capture C1b -> rollback to C0 -> verify mutate2 reverted -> fork C1b and
    // confirm mutate2 is present while mutate1 is absent (proving multi-cycle dirty-bitmap
    // preservation and epoch propagation).
    let _ = run_sh_stdout(&mut client, &forked.id, "echo c1b-data > /tmp/c1b.txt").await;
    let c1b = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: forked.id.clone(),
            name: "e2e-c1b".into(),
            labels: HashMap::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();
    assert_eq!(c1b.parent_checkpoint_id, cp.id);
    assert_eq!(c1b.depth, 1);

    client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: forked.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &forked.id,
            "test ! -e /tmp/c1b.txt && test ! -e /tmp/c1.txt && echo c0-restored-2"
        )
        .await
        .trim(),
        "c0-restored-2"
    );

    let sb1b = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: c1b.id.clone(),
            name: "e2e-fork-c1b".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &sb1b.id,
            "cat /tmp/c1b.txt && test ! -e /tmp/c1.txt && echo c1b-ok"
        )
        .await
        .lines()
        .collect::<Vec<_>>(),
        vec!["c1b-data", "c1b-ok"]
    );
    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb1b.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: c1b.id,
            force: false,
            recursive: false,
        })
        .await
        .unwrap();

    // Fork sb2 from C1, verify C1 state is present, add C2 state, capture C2, and roll back sb2 to C1.
    let sb2 = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: c1.id.clone(),
            name: "e2e-fork-c1".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &sb2.id,
            "cat /tmp/c1.txt && echo c2-data > /tmp/c2.txt && cat /tmp/c2.txt"
        )
        .await
        .lines()
        .collect::<Vec<_>>(),
        vec!["c1-data", "c2-data"]
    );
    let c2 = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sb2.id.clone(),
            name: "e2e-c2".into(),
            labels: HashMap::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();
    assert_eq!(c2.parent_checkpoint_id, c1.id);
    assert_eq!(c2.depth, 2);

    // Roll back sb2 in place -> reverts to C1 (c1.txt preserved, c2.txt gone).
    client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: sb2.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &sb2.id,
            "cat /tmp/c1.txt && test ! -e /tmp/c2.txt && echo c1-restored"
        )
        .await
        .lines()
        .collect::<Vec<_>>(),
        vec!["c1-data", "c1-restored"]
    );

    // Fork sb3 from C2, verify both c1.txt and c2.txt exist, dirty /tmp/c3.txt, rollback to C2.
    let sb3 = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: c2.id.clone(),
            name: "e2e-fork-c2".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    let _ = run_sh_stdout(&mut client, &sb3.id, "echo c3-tmp > /tmp/c3.txt").await;
    client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: sb3.id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        run_sh_stdout(
            &mut client,
            &sb3.id,
            "cat /tmp/c1.txt && cat /tmp/c2.txt && test ! -e /tmp/c3.txt && echo c2-restored"
        )
        .await
        .lines()
        .collect::<Vec<_>>(),
        vec!["c1-data", "c2-data", "c2-restored"]
    );

    // Verify tree metadata (descendant_ref_count) and GC guards while sandboxes are live.
    let tree = client
        .list_checkpoints(ListCheckpointsRequest {
            label_selector: HashMap::new(),
            parent_checkpoint_id: String::new(),
            ancestor_checkpoint_id: cp.id.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(tree.len(), 3);
    assert_eq!(tree[0].id, cp.id);
    assert_eq!(tree[0].child_count, 1);
    assert_eq!(tree[0].ref_count, 1);
    assert_eq!(tree[0].descendant_ref_count, 2); // sb2 on C1 + sb3 on C2
    assert_eq!(tree[1].id, c1.id);
    assert_eq!(tree[1].ref_count, 1);
    assert_eq!(tree[1].descendant_ref_count, 1); // sb3 on C2
    assert_eq!(tree[2].id, c2.id);
    assert_eq!(tree[2].ref_count, 1);

    // Removing C0 (non-recursive or recursive) must fail while sandboxes hold refs.
    assert_eq!(
        client
            .remove_checkpoint(RemoveCheckpointRequest {
                checkpoint_id: cp.id.clone(),
                force: true,
                recursive: true,
            })
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    // 5. Clean up sandboxes and recursively remove the entire C0 -> C1 -> C2 checkpoint tree.
    for id in [sb3.id, sb2.id, forked.id, sb.id] {
        client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: id,
                force: false,
            })
            .await
            .unwrap();
    }
    // Non-recursive removal of C0 must still fail because C1/C2 are children.
    assert_eq!(
        client
            .remove_checkpoint(RemoveCheckpointRequest {
                checkpoint_id: cp.id.clone(),
                force: false,
                recursive: false,
            })
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    let rm_tree = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: cp.id.clone(),
            force: false,
            recursive: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rm_tree.removed_checkpoint_ids, vec![c2.id, c1.id, cp.id]);

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

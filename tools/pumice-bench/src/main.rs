//! Reproducible live KVM acceptance & 6-gate benchmark suite for Pumice MVP 1.
//!
//! Runs against the real musl release `firecracker` (default production seccomp),
//! `pumiced`, `pumice` (`pumice mcp`), and verified offline base assets on `/dev/kvm`.

mod assets;
mod gates;
mod mcp_dogfood;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use hyper_util::rt::TokioIo;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CreateCheckpointRequest, CreateSandboxRequest, GetCapabilitiesRequest, RemoveCheckpointRequest,
    RemoveSandboxRequest, SandboxState,
};
use serde::Serialize;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use crate::assets::{
    ResolvedAssets, RootfsFs, RootfsFsArg, SingleRootfsSelection, prepare_assets_view,
    read_host_loadavg, validate_assets_selection,
};
use crate::gates::{
    BenchParams, Gate1Result, Gate2Result, Gate3Result, Gate4Result, Gate5Result, run_command_ok,
    run_gate1_control_plane, run_gate2_warm_fork, run_gate3_rollback, run_gate4_idle_cpu,
    run_gate5_concurrent_siblings,
};
use crate::mcp_dogfood::{Gate6Result, run_gate6_mcp_dogfood};

#[derive(Debug, Parser)]
#[command(
    name = "pumice-bench",
    about = "Pumice MVP 1 live KVM 6-gate benchmark & acceptance suite"
)]
struct Args {
    /// Path to musl release `firecracker` binary (must use default seccomp).
    #[arg(long, env = "PUMICE_FIRECRACKER_BIN")]
    firecracker_bin: PathBuf,

    /// Path to release `pumiced` daemon binary.
    #[arg(long, env = "PUMICE_DAEMON_BIN")]
    pumiced_bin: PathBuf,

    /// Path to release `pumice` CLI binary.
    #[arg(long, env = "PUMICE_CLI_BIN")]
    pumice_bin: PathBuf,

    /// Directory containing verified offline assets (`vmlinux`, `rootfs.ext4`/`rootfs.erofs`,
    /// `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR", default_value_os_t = default_assets_dir())]
    assets_dir: PathBuf,

    /// Rootfs filesystem to benchmark (`auto`, `ext4`, `erofs`, or `both` for side-by-side
    /// comparison).
    #[arg(long, value_enum, default_value_t = RootfsFsArg::Auto, env = "PUMICE_BENCH_ROOTFS_FS")]
    rootfs_fs: RootfsFsArg,

    /// Optional explicit 2 MiB-aligned rootfs image path override (incompatible with `--rootfs-fs
    /// both`).
    #[arg(long, env = "PUMICE_BENCH_ROOTFS_PATH")]
    rootfs_path: Option<PathBuf>,

    /// Emit full structured JSON report to stdout.
    #[arg(long)]
    json: bool,

    /// Number of measured control-plane ping RTT iterations (Gate 1a).
    #[arg(long, default_value_t = 200)]
    ping_runs: usize,

    /// Number of measured minimal `/bin/echo` exec iterations over UDS gRPC (Gate 1b).
    #[arg(long, default_value_t = 100)]
    exec_runs: usize,

    /// Number of measured warm fork-to-first-exec iterations (Gate 2).
    #[arg(long, default_value_t = 15)]
    fork_runs: usize,

    /// Number of measured rollback iterations per dirty working set size (Gate 3).
    #[arg(long, default_value_t = 15)]
    rollback_runs: usize,

    /// Idle measurement duration in seconds (Gate 4, must be >= 5).
    #[arg(long, default_value_t = 5)]
    idle_secs: u64,
}

#[derive(Debug, Serialize)]
struct SuiteReport {
    firecracker_bin: String,
    pumiced_bin: String,
    pumice_bin: String,
    assets_dir: String,
    rootfs_fs: String,
    rootfs_path: String,
    rootfs_size_bytes: u64,
    guest_rootfs_verified: String,
    host_loadavg_start: String,
    host_loadavg_end: String,
    gate1: Gate1Result,
    gate2: Gate2Result,
    gate3: Gate3Result,
    gate4: Gate4Result,
    gate5: Gate5Result,
    gate6: Gate6Result,
    all_passed: bool,
}

#[derive(Debug, Serialize)]
struct ComparisonReport {
    ext4: SuiteReport,
    erofs: SuiteReport,
    all_passed: bool,
}

/// RAII guard for the spawned `pumiced` process (terminates only this exact child PID).
struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn(
        pumiced_bin: &Path,
        firecracker_bin: &Path,
        assets_dir: &Path,
        sock_path: &Path,
        state_dir: &Path,
        log_path: &Path,
    ) -> Result<Self> {
        let log_file = std::fs::File::create(log_path)
            .with_context(|| format!("failed to create daemon log {}", log_path.display()))?;
        let log_err = log_file.try_clone()?;

        let child = std::process::Command::new(pumiced_bin)
            .args([
                "--socket",
                sock_path.to_str().context("non-UTF8 socket path")?,
                "--state-dir",
                state_dir.to_str().context("non-UTF8 state dir")?,
                "--assets-dir",
                assets_dir.to_str().context("non-UTF8 assets dir")?,
                "--firecracker-bin",
                firecracker_bin
                    .to_str()
                    .context("non-UTF8 firecracker path")?,
                "--spare-pool-size",
                "4",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .with_context(|| format!("failed to spawn {}", pumiced_bin.display()))?;
        Ok(Self { child })
    }

    fn shutdown(mut self) {
        let pid = self.child.id();
        if let Ok(raw_pid) = i32::try_from(pid)
            && raw_pid > 0
        {
            // SAFETY: `raw_pid` is the exact PID of our direct child process.
            let _ = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub(crate) async fn connect_uds(sock: &Path) -> Result<SandboxServiceClient<Channel>> {
    let sock = sock.to_path_buf();
    let channel = Endpoint::try_from("http://[::]:50051")
        .context("invalid tonic UDS placeholder URI")?
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .context("failed to connect to pumiced UDS")?;
    Ok(SandboxServiceClient::new(channel))
}

async fn wait_for_daemon(sock: &Path, timeout: Duration) -> Result<SandboxServiceClient<Channel>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(mut client) = connect_uds(sock).await
            && client
                .get_capabilities(GetCapabilitiesRequest {})
                .await
                .is_ok()
        {
            return Ok(client);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for pumiced at {}", sock.display());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(passed) => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("pumice-bench error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn default_assets_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("pumice/assets/default");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".local/share/pumice/assets/default");
    }
    PathBuf::from(".local/share/pumice/assets/default")
}

async fn run() -> Result<bool> {
    let mut args = Args::parse();
    for (label, path) in [
        ("firecracker-bin", &mut args.firecracker_bin),
        ("pumiced-bin", &mut args.pumiced_bin),
        ("pumice-bin", &mut args.pumice_bin),
        ("assets-dir", &mut args.assets_dir),
    ] {
        if !path.exists() {
            bail!("{label} does not exist: {}", path.display());
        }
        *path = std::fs::canonicalize(&*path)
            .with_context(|| format!("failed to canonicalize {label} {}", path.display()))?;
    }

    if args.rootfs_fs == RootfsFsArg::Both && args.rootfs_path.is_some() {
        bail!("--rootfs-path cannot be combined with --rootfs-fs both");
    }
    if let Some(rootfs_path) = &mut args.rootfs_path {
        if !rootfs_path.exists() {
            bail!("rootfs-path does not exist: {}", rootfs_path.display());
        }
        *rootfs_path = std::fs::canonicalize(&*rootfs_path).with_context(|| {
            format!(
                "failed to canonicalize rootfs-path {}",
                rootfs_path.display()
            )
        })?;
    }

    match args.rootfs_fs {
        RootfsFsArg::Both => {
            // Fail fast on missing images, bad superblocks, missing digests, or pre-EROFS kernels
            // before spending time running the first live KVM suite.
            validate_assets_selection(
                &args.assets_dir,
                SingleRootfsSelection::Specific(RootfsFs::Ext4),
                None,
            )
            .context("ext4 asset pre-validation failed")?;
            validate_assets_selection(
                &args.assets_dir,
                SingleRootfsSelection::Specific(RootfsFs::Erofs),
                None,
            )
            .context("erofs asset pre-validation failed")?;

            let ext4 = run_single_fs(&args, SingleRootfsSelection::Specific(RootfsFs::Ext4))
                .await
                .context("ext4 benchmark run failed")?;
            let erofs = run_single_fs(&args, SingleRootfsSelection::Specific(RootfsFs::Erofs))
                .await
                .context("erofs benchmark run failed")?;
            let all_passed = ext4.all_passed && erofs.all_passed;
            let cmp = ComparisonReport {
                ext4,
                erofs,
                all_passed,
            };
            if args.json {
                println!("{}", serde_json::to_string_pretty(&cmp)?);
            } else {
                print_summary_table(&cmp.ext4);
                print_summary_table(&cmp.erofs);
                print_comparison_table(&cmp);
            }
            Ok(cmp.all_passed)
        }
        other => {
            let selection = match other {
                RootfsFsArg::Auto => SingleRootfsSelection::Auto,
                RootfsFsArg::Ext4 => SingleRootfsSelection::Specific(RootfsFs::Ext4),
                RootfsFsArg::Erofs => SingleRootfsSelection::Specific(RootfsFs::Erofs),
                RootfsFsArg::Both => unreachable!("handled above"),
            };
            let report = run_single_fs(&args, selection).await?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_summary_table(&report);
            }
            Ok(report.all_passed)
        }
    }
}

async fn run_single_fs(args: &Args, selection: SingleRootfsSelection) -> Result<SuiteReport> {
    let tmp = tempfile::tempdir().context("failed to create bench tempdir")?;
    let view_dir = tmp.path().join("assets-view");
    let resolved = prepare_assets_view(
        &args.assets_dir,
        selection,
        args.rootfs_path.as_deref(),
        &view_dir,
    )?;

    let sock_path = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let log_path = tmp.path().join("pumiced.log");
    std::fs::create_dir_all(sock_path.parent().context("sock parent")?)?;

    let daemon = DaemonGuard::spawn(
        &args.pumiced_bin,
        &args.firecracker_bin,
        &resolved.daemon_assets_dir,
        &sock_path,
        &state_dir,
        &log_path,
    )?;

    let suite_res = run_suite(args, &resolved, &sock_path, &state_dir, tmp.path()).await;
    daemon.shutdown();

    match suite_res {
        Ok(report) => Ok(report),
        Err(err) => {
            if let Ok(log) = std::fs::read_to_string(&log_path)
                && !log.trim().is_empty()
            {
                let tail: Vec<&str> = log.lines().rev().take(40).collect();
                eprintln!("=== pumiced.log tail ({}) ===", resolved.rootfs_fs);
                for line in tail.into_iter().rev() {
                    eprintln!("{line}");
                }
            }
            Err(err)
        }
    }
}

async fn run_suite(
    args: &Args,
    resolved: &ResolvedAssets,
    sock_path: &Path,
    state_dir: &Path,
    work_root: &Path,
) -> Result<SuiteReport> {
    let host_loadavg_start = read_host_loadavg();
    let mut client = wait_for_daemon(sock_path, Duration::from_secs(10)).await?;
    let caps = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await?
        .into_inner();
    if !caps.kvm_available || !caps.assets_ready {
        bail!(
            "host prerequisites not met: kvm_available={} assets_ready={} caps={caps:?}",
            caps.kvm_available,
            caps.assets_ready
        );
    }

    // Boot a single warm baseline sandbox (256 MiB RAM, 1 vCPU), seed C0 state + pre-warmed
    // background daemon, and capture warm baseline checkpoint C0.
    let created = client
        .create_sandbox(CreateSandboxRequest {
            name: "bench-base".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            env: HashMap::new(),
            labels: HashMap::from([("pumice.cold".into(), "true".into())]),
            assets_dir: String::new(),
            boot_timeout_ms: 15_000,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await?
        .into_inner();
    let base_sb = created.sandbox.context("empty CreateSandboxResponse")?;
    if base_sb.state != SandboxState::Ready as i32 {
        bail!("base sandbox did not reach READY");
    }

    // Confirm inside the live guest kernel that the requested rootfs filesystem actually mounted.
    let guest_rootfs_verified = run_command_ok(
        &mut client,
        &base_sb.id,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "if [ -d /sys/fs/erofs/pmem0 ]; then printf 'erofs'; elif [ -d /sys/fs/ext4/pmem0 ]; \
             then printf 'ext4'; else found=''; for fs in erofs ext4; do for d in \
             /sys/fs/\"$fs\"/pmem*; do [ -d \"$d\" ] && found=\"$fs\" && break 2; done; done; if \
             [ -n \"$found\" ]; then printf '%s' \"$found\"; else dmesg 2>/dev/null | sed -n \
             's/.*Mounted root (\\([a-z0-9]*\\) filesystem).*/\\1/p' | head -n 1; fi; fi"
                .into(),
        ],
    )
    .await?
    .trim()
    .to_owned();
    if guest_rootfs_verified != resolved.rootfs_fs.as_str() {
        bail!(
            "guest rootfs mismatch: expected '{}' but live guest reported {:?}",
            resolved.rootfs_fs,
            guest_rootfs_verified
        );
    }

    // Prepare C0 fixture: baseline file, detached long-lived background daemon process, and
    // warm `/bin/echo` binary in guest page cache.
    let setup_out = run_command_ok(
        &mut client,
        &base_sb.id,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "mkdir -p /workspace && printf 'c0-v1\\n' > /workspace/baseline.txt && (sleep 3600 \
             </dev/null >/dev/null 2>&1 & echo $! > /workspace/daemon.pid) && kill -0 $(cat \
             /workspace/daemon.pid) && /bin/echo warm >/dev/null && cat /workspace/baseline.txt"
                .into(),
        ],
    )
    .await?;
    if !setup_out.contains("c0-v1") {
        bail!("unexpected C0 setup stdout: {setup_out:?}");
    }

    let c0 = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: base_sb.id.clone(),
            name: "bench-c0".into(),
            labels: HashMap::new(),
        })
        .await?
        .into_inner()
        .checkpoint
        .context("empty CreateCheckpointResponse")?;

    // Remove the cold boot source sandbox now that C0 is captured.
    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: base_sb.id.clone(),
            force: false,
        })
        .await?;

    // Locate C0 snapshot + memory files on disk for direct VMM <-> agent Gate 1a ping RTT.
    let c0_dir = state_dir.join("checkpoints").join(&c0.id);
    let c0_snap = c0_dir.join("state.snap");
    let c0_mem = c0_dir.join("mem.bin");

    let params = BenchParams {
        ping_runs: args.ping_runs,
        exec_runs: args.exec_runs,
        fork_runs: args.fork_runs,
        rollback_runs: args.rollback_runs,
        idle_secs: args.idle_secs.max(5),
    };

    // Wait briefly so SpareVmmPool has pre-warmed idle Firecracker processes ready.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let gate1 = run_gate1_control_plane(
        &mut client,
        &args.firecracker_bin,
        &c0.id,
        &c0_snap,
        &c0_mem,
        &params,
    )
    .await
    .context("Gate 1 failed")?;

    let gate2 = run_gate2_warm_fork(&mut client, &c0.id, &params)
        .await
        .context("Gate 2 failed")?;

    let gate3 = run_gate3_rollback(&mut client, &c0.id, &params)
        .await
        .context("Gate 3 failed")?;

    let gate4 = run_gate4_idle_cpu(&mut client, &c0.id, &params)
        .await
        .context("Gate 4 failed")?;

    let gate5 = run_gate5_concurrent_siblings(sock_path, &c0.id)
        .await
        .context("Gate 5 failed")?;

    // Remove C0 before Gate 6 dogfooding so Gate 6 starts with a clean daemon.
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: c0.id,
            force: false,
            recursive: false,
        })
        .await?;

    let gate6 = run_gate6_mcp_dogfood(&args.pumice_bin, sock_path, work_root)
        .await
        .context("Gate 6 failed")?;

    let all_passed = gate1.passed
        && gate2.passed
        && gate3.passed
        && gate4.passed
        && gate5.passed
        && gate6.passed;

    let host_loadavg_end = read_host_loadavg();

    Ok(SuiteReport {
        firecracker_bin: args.firecracker_bin.display().to_string(),
        pumiced_bin: args.pumiced_bin.display().to_string(),
        pumice_bin: args.pumice_bin.display().to_string(),
        assets_dir: args.assets_dir.display().to_string(),
        rootfs_fs: resolved.rootfs_fs.as_str().to_owned(),
        rootfs_path: resolved.rootfs_path.display().to_string(),
        rootfs_size_bytes: resolved.rootfs_size_bytes,
        guest_rootfs_verified,
        host_loadavg_start,
        host_loadavg_end,
        gate1,
        gate2,
        gate3,
        gate4,
        gate5,
        gate6,
        all_passed,
    })
}

fn print_summary_table(r: &SuiteReport) {
    let status = |ok: bool| if ok { "PASS" } else { "FAIL" };
    println!();
    println!(
        "=== Pumice MVP 1 — Live KVM 6-Gate Acceptance & Benchmark Report [{}] ===",
        r.rootfs_fs
    );
    println!("Firecracker : {} (default seccomp)", r.firecracker_bin);
    println!("Assets      : {}", r.assets_dir);
    println!(
        "Rootfs      : {} ({} MiB, fs={}, guest_verified={})",
        r.rootfs_path,
        r.rootfs_size_bytes / (1024 * 1024),
        r.rootfs_fs,
        r.guest_rootfs_verified
    );
    println!(
        "Host loadavg: start=[{}] | end=[{}]",
        r.host_loadavg_start, r.host_loadavg_end
    );
    println!();
    println!("| Gate | Metric | Target | Measured (p50 / p95 / p99 or value) | Status |");
    println!("| --- | --- | --- | --- | --- |");
    println!(
        "| 1a | Control-plane ping RTT (VMM <-> agent, n={}) | p50 < 50 us | {:.1} / {:.1} / \
         {:.1} us | {} |",
        r.gate1.ping_rtt_us.count,
        r.gate1.ping_rtt_us.p50,
        r.gate1.ping_rtt_us.p95,
        r.gate1.ping_rtt_us.p99,
        status(r.gate1.ping_passed),
    );
    println!(
        "| 1b | Minimal exec (/bin/echo over UDS gRPC, n={}) | p50 < 2.0 ms | {:.3} / {:.3} / \
         {:.3} ms | {} |",
        r.gate1.exec_ms.count,
        r.gate1.exec_ms.p50,
        r.gate1.exec_ms.p95,
        r.gate1.exec_ms.p99,
        status(r.gate1.exec_passed),
    );
    println!(
        "| 2 | Warm Base Fork-to-first-exec (n={}) | p50 < 5.0 ms | {:.3} / {:.3} / {:.3} ms \
         (fork-only p50={:.3} ms) | {} |",
        r.gate2.fork_to_first_exec_ms.count,
        r.gate2.fork_to_first_exec_ms.p50,
        r.gate2.fork_to_first_exec_ms.p95,
        r.gate2.fork_to_first_exec_ms.p99,
        r.gate2.fork_only_ms.p50,
        status(r.gate2.passed),
    );
    for set in &r.gate3.sets {
        println!(
            "| 3 ({} MiB) | In-place rollback under default seccomp (n={}) | p50 < 1000 us | VMM \
             {:.1} / {:.1} / {:.1} us (gRPC p50={:.1} us, avg_pages={}) | {} |",
            set.dirty_mib,
            set.vmm_rollback_us.count,
            set.vmm_rollback_us.p50,
            set.vmm_rollback_us.p95,
            set.vmm_rollback_us.p99,
            set.grpc_rollback_us.p50,
            set.avg_dirty_pages,
            status(set.passed),
        );
    }
    println!(
        "| 4 | Idle host CPU per READY sandbox ({:.2}s window) | < 0.10% vCPU | {:.4}% vCPU \
         (post-idle wakeup ok={}) | {} |",
        r.gate4.elapsed_secs,
        r.gate4.cpu_percent,
        r.gate4.wakeup_ok,
        status(r.gate4.passed),
    );
    println!(
        "| 5 | 16 concurrent siblings + isolation + RAM sharing | 16 isolated, PSS << RSS | mean \
         RSS={:.1} MiB, PSS={:.1} MiB (PSS/RSS={:.2}x, Shared={:.1} MiB) | {} |",
        r.gate5.mean_rss_kib / 1024.0,
        r.gate5.mean_pss_kib / 1024.0,
        r.gate5.pss_to_rss_ratio,
        r.gate5.mean_shared_clean_kib / 1024.0,
        status(r.gate5.passed),
    );
    println!(
        "| 6 | Real `pumice mcp` stdio dogfood workflow | zero non-JSON stdout, full loop | {} \
         JSON-RPC stdout lines, {} non-JSON, {} steps | {} |",
        r.gate6.jsonrpc_stdout_lines,
        r.gate6.non_json_stdout_lines,
        r.gate6.steps_completed,
        status(r.gate6.passed),
    );
    println!();
    println!(
        "OVERALL ({}): {}",
        r.rootfs_fs,
        if r.all_passed {
            "ALL 6 GATES PASSED"
        } else {
            "ONE OR MORE GATES FAILED"
        }
    );
}

fn print_comparison_table(cmp: &ComparisonReport) {
    println!();
    println!("=== Pumice MVP 1 — ext4 vs EROFS Side-by-Side Comparison ===");
    println!("| Metric | ext4 | erofs | Delta (erofs vs ext4) |");
    println!("| --- | --- | --- | --- |");
    let ext4_mib = cmp.ext4.rootfs_size_bytes / (1024 * 1024);
    let erofs_mib = cmp.erofs.rootfs_size_bytes / (1024 * 1024);
    println!(
        "| Rootfs image size | {ext4_mib} MiB | {erofs_mib} MiB | {:+} MiB |",
        i64::try_from(erofs_mib).unwrap_or(0) - i64::try_from(ext4_mib).unwrap_or(0),
    );
    println!(
        "| Gate 1a Ping RTT p50 | {:.1} us | {:.1} us | {:+.1} us |",
        cmp.ext4.gate1.ping_rtt_us.p50,
        cmp.erofs.gate1.ping_rtt_us.p50,
        cmp.erofs.gate1.ping_rtt_us.p50 - cmp.ext4.gate1.ping_rtt_us.p50,
    );
    println!(
        "| Gate 1b Minimal exec p50 | {:.3} ms | {:.3} ms | {:+.3} ms |",
        cmp.ext4.gate1.exec_ms.p50,
        cmp.erofs.gate1.exec_ms.p50,
        cmp.erofs.gate1.exec_ms.p50 - cmp.ext4.gate1.exec_ms.p50,
    );
    println!(
        "| Gate 2 Fork-to-first-exec p50 | {:.3} ms | {:.3} ms | {:+.3} ms |",
        cmp.ext4.gate2.fork_to_first_exec_ms.p50,
        cmp.erofs.gate2.fork_to_first_exec_ms.p50,
        cmp.erofs.gate2.fork_to_first_exec_ms.p50 - cmp.ext4.gate2.fork_to_first_exec_ms.p50,
    );
    for (e4, er) in cmp.ext4.gate3.sets.iter().zip(cmp.erofs.gate3.sets.iter()) {
        println!(
            "| Gate 3 ({} MiB) VMM rollback p50 | {:.1} us | {:.1} us | {:+.1} us |",
            e4.dirty_mib,
            e4.vmm_rollback_us.p50,
            er.vmm_rollback_us.p50,
            er.vmm_rollback_us.p50 - e4.vmm_rollback_us.p50,
        );
    }
    println!(
        "| Gate 4 Idle host CPU | {:.4}% vCPU | {:.4}% vCPU | {:+.4}% |",
        cmp.ext4.gate4.cpu_percent,
        cmp.erofs.gate4.cpu_percent,
        cmp.erofs.gate4.cpu_percent - cmp.ext4.gate4.cpu_percent,
    );
    println!(
        "| Gate 5 16-sibling mean RSS / PSS | {:.1} / {:.1} MiB ({:.2}x) | {:.1} / {:.1} MiB \
         ({:.2}x) | {:+.1} / {:+.1} MiB |",
        cmp.ext4.gate5.mean_rss_kib / 1024.0,
        cmp.ext4.gate5.mean_pss_kib / 1024.0,
        cmp.ext4.gate5.pss_to_rss_ratio,
        cmp.erofs.gate5.mean_rss_kib / 1024.0,
        cmp.erofs.gate5.mean_pss_kib / 1024.0,
        cmp.erofs.gate5.pss_to_rss_ratio,
        (cmp.erofs.gate5.mean_rss_kib - cmp.ext4.gate5.mean_rss_kib) / 1024.0,
        (cmp.erofs.gate5.mean_pss_kib - cmp.ext4.gate5.mean_pss_kib) / 1024.0,
    );
    let gate6_delta = if cmp.ext4.gate6.passed
        && cmp.erofs.gate6.passed
        && cmp.ext4.gate6.steps_completed == cmp.erofs.gate6.steps_completed
        && cmp.ext4.gate6.non_json_stdout_lines == cmp.erofs.gate6.non_json_stdout_lines
    {
        "parity"
    } else if cmp.ext4.gate6.passed && cmp.erofs.gate6.passed {
        "pass (diff)"
    } else {
        "FAIL"
    };
    println!(
        "| Gate 6 MCP dogfood | {} steps ({} non-JSON) | {} steps ({} non-JSON) | {gate6_delta} |",
        cmp.ext4.gate6.steps_completed,
        cmp.ext4.gate6.non_json_stdout_lines,
        cmp.erofs.gate6.steps_completed,
        cmp.erofs.gate6.non_json_stdout_lines,
    );
    println!();
    println!(
        "OVERALL (ext4 + erofs): {}",
        if cmp.all_passed {
            "BOTH SUITES PASSED ALL 6 GATES"
        } else {
            "ONE OR MORE GATES FAILED"
        }
    );
}

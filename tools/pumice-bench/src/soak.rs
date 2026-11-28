//! Concurrent soak/stress benchmark mode for `pumiced`.
//!
//! Runs `concurrency` parallel worker loops executing:
//! `fork -> exec -> rollback -> PTY attach/detach -> workspace sync -> destroy`
//! while monitoring `pumiced` and `pumice-bench` file descriptors, RSS/PSS memory drift,
//! zombie child processes, and per-phase P50/P95/P99 latency distributions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    ForkSandboxRequest, ForkWorkspaceBranchRequest, ListPtySessionsRequest, ListSandboxesRequest,
    PtyConfig, PtySessionState, RemoveSandboxRequest, RollbackSandboxRequest, RunCommandRequest,
    RunInteractiveRequest, SnapshotWorkspaceRequest, SyncWorkspaceFromSandboxRequest,
    SyncWorkspaceToSandboxRequest, run_command_event, run_interactive_request,
};
use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::assets::ResolvedAssets;
use crate::connect_uds;
use crate::gates::{LatencyStats, SmapsRollup, read_smaps_rollup, run_command_ok};

const SOAK_STEP_TIMEOUT: Duration = Duration::from_secs(15);
const FD_SETTLE_TIMEOUT: Duration = Duration::from_secs(8);
const FD_SETTLE_STEP: Duration = Duration::from_millis(150);
const FD_SETTLE_STREAK: usize = 3;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SoakConfig {
    pub concurrency: usize,
    pub duration: Option<Duration>,
    pub iterations_per_worker: Option<usize>,
    pub max_rss_drift_kib: Option<i64>,
    pub max_pss_drift_kib: Option<i64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct ProcResourceSnapshot {
    pub open_fds: usize,
    pub rss_kib: u64,
    pub pss_kib: u64,
    pub shared_clean_kib: u64,
    pub private_dirty_kib: u64,
    pub zombie_processes: usize,
    pub child_processes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LeakedFdInfo {
    pub fd: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SoakLatencies {
    pub fork_ms: LatencyStats,
    pub exec_ms: LatencyStats,
    pub rollback_ms: LatencyStats,
    pub vmm_rollback_us: LatencyStats,
    pub pty_attach_detach_ms: LatencyStats,
    pub workspace_sync_ms: LatencyStats,
    pub destroy_ms: LatencyStats,
    pub iteration_ms: LatencyStats,
}

#[derive(Debug, Serialize)]
pub(crate) struct SoakReport {
    pub firecracker_bin: String,
    pub pumiced_bin: String,
    pub assets_dir: String,
    pub rootfs_fs: String,
    pub rootfs_path: String,
    pub rootfs_size_bytes: u64,
    pub guest_rootfs_verified: String,
    pub host_loadavg_start: String,
    pub host_loadavg_end: String,
    pub concurrency: usize,
    pub iterations_total: usize,
    pub elapsed_secs: f64,
    pub iterations_per_sec: f64,
    pub baseline_pumiced: ProcResourceSnapshot,
    pub final_pumiced: ProcResourceSnapshot,
    pub peak_pumiced_fds: usize,
    pub peak_rss_kib: u64,
    pub peak_pss_kib: u64,
    pub peak_zombies: usize,
    pub baseline_bench_fds: usize,
    pub final_bench_fds: usize,
    pub pumiced_fd_delta: isize,
    pub bench_fd_delta: isize,
    pub rss_drift_kib: i64,
    pub pss_drift_kib: i64,
    pub leaked_sandboxes: usize,
    pub leaked_fd_details: Vec<LeakedFdInfo>,
    pub bench_leaked_fd_details: Vec<LeakedFdInfo>,
    pub fd_leak_free: bool,
    pub zombie_free: bool,
    pub sandbox_cleanup_verified: bool,
    pub rss_drift_ok: bool,
    pub pss_drift_ok: bool,
    pub latencies: SoakLatencies,
    pub passed: bool,
}

#[derive(Debug, Default)]
struct WorkerSamples {
    iterations: usize,
    fork_ms: Vec<f64>,
    exec_ms: Vec<f64>,
    rollback_ms: Vec<f64>,
    vmm_rollback_us: Vec<f64>,
    pty_attach_detach_ms: Vec<f64>,
    workspace_sync_ms: Vec<f64>,
    destroy_ms: Vec<f64>,
    iteration_ms: Vec<f64>,
}

impl WorkerSamples {
    fn merge_from(&mut self, mut other: Self) {
        self.iterations = self.iterations.saturating_add(other.iterations);
        self.fork_ms.append(&mut other.fork_ms);
        self.exec_ms.append(&mut other.exec_ms);
        self.rollback_ms.append(&mut other.rollback_ms);
        self.vmm_rollback_us.append(&mut other.vmm_rollback_us);
        self.pty_attach_detach_ms
            .append(&mut other.pty_attach_detach_ms);
        self.workspace_sync_ms.append(&mut other.workspace_sync_ms);
        self.destroy_ms.append(&mut other.destroy_ms);
        self.iteration_ms.append(&mut other.iteration_ms);
    }
}

/// Snapshot all open file descriptors (`fd_name -> read_link target`) for `pid`.
pub(crate) fn snapshot_fd_targets(pid: u32) -> Result<BTreeMap<String, String>> {
    let fd_dir = format!("/proc/{pid}/fd");
    let entries = std::fs::read_dir(&fd_dir).with_context(|| format!("failed reading {fd_dir}"))?;
    let mut map = BTreeMap::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let target = std::fs::read_link(entry.path())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "<closed>".to_owned());
        map.insert(name, target);
    }
    Ok(map)
}

/// Count currently open file descriptors for `pid`.
pub(crate) fn count_open_fds(pid: u32) -> Result<usize> {
    let fd_dir = format!("/proc/{pid}/fd");
    let entries = std::fs::read_dir(&fd_dir).with_context(|| format!("failed reading {fd_dir}"))?;
    Ok(entries.filter_map(Result::ok).count())
}

/// Return FD entries present in `after` that were absent or changed from `before`.
pub(crate) fn diff_fd_targets(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> Vec<LeakedFdInfo> {
    let mut leaks = Vec::new();
    for (fd, target) in after {
        if before.get(fd) != Some(target) {
            leaks.push(LeakedFdInfo {
                fd: fd.clone(),
                target: target.clone(),
            });
        }
    }
    leaks
}

/// Parse `(state, ppid)` from a `/proc/<pid>/stat` line.
pub(crate) fn parse_proc_stat_state_and_ppid(stat_line: &str) -> Result<(char, u32)> {
    let rparen = stat_line
        .rfind(')')
        .context("malformed /proc/<pid>/stat line (missing ')')")?;
    let after = stat_line
        .get(rparen + 1..)
        .context("malformed /proc/<pid>/stat tail")?
        .trim_start();
    let mut fields = after.split_whitespace();
    let state_str = fields.next().context("missing process state")?;
    let state = state_str.chars().next().context("empty process state")?;
    let ppid: u32 = fields
        .next()
        .context("missing ppid field")?
        .parse()
        .context("invalid ppid field")?;
    Ok((state, ppid))
}

/// Collect zombie `(pid, ppid)` pairs among descendants of `root_pids` from `/proc`.
pub(crate) fn find_zombie_descendants(root_pids: &[u32]) -> Result<Vec<(u32, u32)>> {
    let entries = read_proc_stat_table()?;
    Ok(collect_zombie_descendants_from_table(root_pids, &entries))
}

fn read_proc_stat_table() -> Result<Vec<(u32, u32, char)>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir("/proc").context("failed reading /proc")? {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let stat_path = entry.path().join("stat");
        let Ok(raw) = std::fs::read_to_string(&stat_path) else {
            continue;
        };
        if let Ok((state, ppid)) = parse_proc_stat_state_and_ppid(&raw) {
            entries.push((pid, ppid, state));
        }
    }
    Ok(entries)
}

/// Count direct child processes of `parent_pid` from `/proc`.
pub(crate) fn count_direct_children(parent_pid: u32) -> Result<usize> {
    let entries = read_proc_stat_table()?;
    Ok(entries
        .into_iter()
        .filter(|&(_, ppid, _)| ppid == parent_pid)
        .count())
}

fn collect_zombie_descendants_from_table(
    root_pids: &[u32],
    entries: &[(u32, u32, char)],
) -> Vec<(u32, u32)> {
    let mut children_by_ppid: HashMap<u32, Vec<(u32, char)>> = HashMap::new();
    for &(pid, ppid, state) in entries {
        children_by_ppid.entry(ppid).or_default().push((pid, state));
    }

    let mut visited: HashSet<u32> = root_pids.iter().copied().collect();
    let mut queue: Vec<u32> = root_pids.to_vec();
    let mut zombies = Vec::new();

    while let Some(parent) = queue.pop() {
        if let Some(children) = children_by_ppid.get(&parent) {
            for &(child_pid, state) in children {
                if state == 'Z' {
                    zombies.push((child_pid, parent));
                }
                if visited.insert(child_pid) {
                    queue.push(child_pid);
                }
            }
        }
    }
    zombies.sort_unstable();
    zombies
}

fn signed_delta_usize(after: usize, before: usize) -> isize {
    if after >= before {
        isize::try_from(after - before).unwrap_or(isize::MAX)
    } else {
        -isize::try_from(before - after).unwrap_or(isize::MAX)
    }
}

fn signed_delta_u64(after: u64, before: u64) -> i64 {
    if after >= before {
        i64::try_from(after - before).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(before - after).unwrap_or(i64::MAX)
    }
}

fn sample_proc_resources(pumiced_pid: u32, root_pids: &[u32]) -> Result<ProcResourceSnapshot> {
    let open_fds = count_open_fds(pumiced_pid)?;
    let SmapsRollup {
        rss_kib,
        pss_kib,
        shared_clean_kib,
        private_dirty_kib,
    } = read_smaps_rollup(pumiced_pid)?;
    let entries = read_proc_stat_table()?;
    let zombie_processes = collect_zombie_descendants_from_table(root_pids, &entries).len();
    let child_processes = entries
        .iter()
        .filter(|&&(_, ppid, _)| ppid == pumiced_pid)
        .count();
    Ok(ProcResourceSnapshot {
        open_fds,
        rss_kib,
        pss_kib,
        shared_clean_kib,
        private_dirty_kib,
        zombie_processes,
        child_processes,
    })
}

async fn wait_for_proc_settle(pid: u32, timeout: Duration) -> Result<usize> {
    tokio::time::sleep(Duration::from_millis(200)).await;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut prev = (count_open_fds(pid)?, count_direct_children(pid)?);
    let mut stable_streak = 0usize;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Ok(prev.0);
        }
        tokio::time::sleep(FD_SETTLE_STEP).await;
        let cur = (count_open_fds(pid)?, count_direct_children(pid)?);
        if cur == prev {
            stable_streak += 1;
            if stable_streak >= FD_SETTLE_STREAK {
                return Ok(cur.0);
            }
        } else {
            stable_streak = 0;
            prev = cur;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_soak_suite(
    firecracker_bin: &Path,
    pumiced_bin: &Path,
    assets_dir: &Path,
    resolved: &ResolvedAssets,
    guest_rootfs_verified: String,
    host_loadavg_start: String,
    sock_path: &Path,
    work_root: &Path,
    pumiced_pid: u32,
    checkpoint_id: &str,
    config: SoakConfig,
) -> Result<SoakReport> {
    let bench_pid = std::process::id();
    let root_pids = [pumiced_pid, bench_pid];

    // Prepare host workspace directory and snapshot base branch `soak/base`.
    let host_ws = work_root.join("soak-host-ws");
    std::fs::create_dir_all(host_ws.join("nested"))
        .context("failed to create soak host workspace")?;
    std::fs::write(host_ws.join("app.txt"), "soak-seed\n")?;
    std::fs::write(host_ws.join("nested").join("info.txt"), "nested-seed\n")?;

    let mut ctrl = connect_uds(sock_path).await?;
    ctrl.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: host_ws.to_string_lossy().into_owned(),
        branch: "soak/base".into(),
        message: "soak baseline workspace".into(),
        author: "pumice-bench".into(),
        git_repo: false,
    })
    .await
    .context("failed to snapshot soak/base workspace")?;

    for w in 0..config.concurrency {
        let branch = format!("soak/worker-{w}");
        ctrl.fork_workspace_branch(ForkWorkspaceBranchRequest {
            source_branch: "soak/base".into(),
            new_branch: branch,
        })
        .await
        .with_context(|| format!("failed to fork workspace branch for worker {w}"))?;
    }

    // Warmup wave at full concurrency so Tokio threads, gRPC pools, CAS handles, and
    // SpareVmmPool settle before taking the FD & RSS/PSS baseline.
    let mut warmup_set = JoinSet::new();
    for w in 0..config.concurrency {
        let sock = sock_path.to_path_buf();
        let cp = checkpoint_id.to_string();
        let branch = format!("soak/worker-{w}");
        warmup_set.spawn(async move {
            let mut client = connect_uds(&sock).await?;
            run_single_soak_iteration(&mut client, &cp, &branch, w, 0, true).await?;
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = warmup_set.join_next().await {
        res??;
    }

    let warmup_remaining = ctrl
        .list_sandboxes(ListSandboxesRequest::default())
        .await?
        .into_inner()
        .sandboxes;
    if !warmup_remaining.is_empty() {
        bail!("warmup left {} active sandboxes", warmup_remaining.len());
    }

    let _ = wait_for_proc_settle(pumiced_pid, FD_SETTLE_TIMEOUT).await?;
    let baseline_fd_targets = snapshot_fd_targets(pumiced_pid)?;
    let baseline_pumiced = sample_proc_resources(pumiced_pid, &root_pids)?;
    let baseline_bench_fd_targets = snapshot_fd_targets(bench_pid)?;
    let baseline_bench_fds = baseline_bench_fd_targets.len();

    // Launch background resource sampler during the soak run.
    let stop_monitor = Arc::new(AtomicBool::new(false));
    let monitor_stop = Arc::clone(&stop_monitor);
    let monitor_task = tokio::spawn(async move {
        let mut peak_fds = baseline_pumiced.open_fds;
        let mut peak_rss = baseline_pumiced.rss_kib;
        let mut peak_pss = baseline_pumiced.pss_kib;
        let mut peak_zombies = baseline_pumiced.zombie_processes;

        while !monitor_stop.load(Ordering::Relaxed) {
            if let Ok(snap) = sample_proc_resources(pumiced_pid, &[pumiced_pid, bench_pid]) {
                peak_fds = peak_fds.max(snap.open_fds);
                peak_rss = peak_rss.max(snap.rss_kib);
                peak_pss = peak_pss.max(snap.pss_kib);
                peak_zombies = peak_zombies.max(snap.zombie_processes);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        (peak_fds, peak_rss, peak_pss, peak_zombies)
    });

    let soak_start = Instant::now();
    let deadline = config.duration.map(|d| soak_start + d);
    let abort_workers = Arc::new(AtomicBool::new(false));
    let mut workers = JoinSet::new();
    for w in 0..config.concurrency {
        let sock = sock_path.to_path_buf();
        let cp = checkpoint_id.to_string();
        let branch = format!("soak/worker-{w}");
        let max_iters = config.iterations_per_worker;
        let abort_flag = Arc::clone(&abort_workers);
        workers.spawn(async move {
            let mut client = match connect_uds(&sock).await {
                Ok(c) => c,
                Err(err) => {
                    abort_flag.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            };
            let mut stats = WorkerSamples::default();
            let mut iter = 1usize;
            loop {
                if abort_flag.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(limit) = max_iters
                    && stats.iterations >= limit
                {
                    break;
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    break;
                }
                let sample = match run_single_soak_iteration(
                    &mut client,
                    &cp,
                    &branch,
                    w,
                    iter,
                    false,
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        abort_flag.store(true, Ordering::Relaxed);
                        return Err(err);
                    }
                };
                stats.iterations += 1;
                stats.fork_ms.push(sample.fork_ms);
                stats.exec_ms.push(sample.exec_ms);
                stats.rollback_ms.push(sample.rollback_ms);
                stats.vmm_rollback_us.push(sample.vmm_rollback_us);
                stats.pty_attach_detach_ms.push(sample.pty_attach_detach_ms);
                stats.workspace_sync_ms.push(sample.workspace_sync_ms);
                stats.destroy_ms.push(sample.destroy_ms);
                stats.iteration_ms.push(sample.iteration_ms);
                iter += 1;
            }
            Ok::<WorkerSamples, anyhow::Error>(stats)
        });
    }

    let mut merged = WorkerSamples::default();
    let mut worker_err: Option<anyhow::Error> = None;
    while let Some(res) = workers.join_next().await {
        match res {
            Ok(Ok(samples)) => merged.merge_from(samples),
            Ok(Err(err)) => {
                abort_workers.store(true, Ordering::Relaxed);
                if worker_err.is_none() {
                    worker_err = Some(err);
                }
            }
            Err(join_err) => {
                abort_workers.store(true, Ordering::Relaxed);
                if worker_err.is_none() {
                    worker_err = Some(anyhow::anyhow!("soak worker panicked: {join_err}"));
                }
            }
        }
    }

    stop_monitor.store(true, Ordering::Relaxed);
    let (mut peak_pumiced_fds, mut peak_rss_kib, mut peak_pss_kib, mut peak_zombies) =
        monitor_task.await.unwrap_or((
            baseline_pumiced.open_fds,
            baseline_pumiced.rss_kib,
            baseline_pumiced.pss_kib,
            0,
        ));

    if let Some(err) = worker_err {
        return Err(err);
    }

    let elapsed_secs = soak_start.elapsed().as_secs_f64().max(1e-6);

    // Verify all sandboxes were destroyed and settle FDs before final resource assertions.
    let remaining_sandboxes = ctrl
        .list_sandboxes(ListSandboxesRequest::default())
        .await?
        .into_inner()
        .sandboxes;
    let leaked_sandboxes = remaining_sandboxes.len();

    let _ = wait_for_proc_settle(pumiced_pid, FD_SETTLE_TIMEOUT).await?;
    let final_fd_targets = snapshot_fd_targets(pumiced_pid)?;
    let final_pumiced = sample_proc_resources(pumiced_pid, &root_pids)?;
    let final_bench_fd_targets = snapshot_fd_targets(bench_pid)?;
    let final_bench_fds = final_bench_fd_targets.len();

    peak_pumiced_fds = peak_pumiced_fds.max(final_pumiced.open_fds);
    peak_rss_kib = peak_rss_kib.max(final_pumiced.rss_kib);
    peak_pss_kib = peak_pss_kib.max(final_pumiced.pss_kib);
    peak_zombies = peak_zombies.max(final_pumiced.zombie_processes);

    let pumiced_fd_delta = signed_delta_usize(final_pumiced.open_fds, baseline_pumiced.open_fds);
    let bench_fd_delta = signed_delta_usize(final_bench_fds, baseline_bench_fds);
    let rss_drift_kib = signed_delta_u64(final_pumiced.rss_kib, baseline_pumiced.rss_kib);
    let pss_drift_kib = signed_delta_u64(final_pumiced.pss_kib, baseline_pumiced.pss_kib);

    let leaked_fd_details = if pumiced_fd_delta > 0 {
        diff_fd_targets(&baseline_fd_targets, &final_fd_targets)
    } else {
        Vec::new()
    };
    let bench_leaked_fd_details = if bench_fd_delta > 0 {
        diff_fd_targets(&baseline_bench_fd_targets, &final_bench_fd_targets)
    } else {
        Vec::new()
    };

    let fd_leak_free = pumiced_fd_delta <= 0 && bench_fd_delta <= 0;
    // Mid-soak 500ms polls can transiently observe a child in 'Z' during the sub-ms window between
    // SIGKILL and Tokio's `child.wait()` reaping it; leaked zombies show up after settle.
    let zombie_free = final_pumiced.zombie_processes == 0;
    let sandbox_cleanup_verified =
        leaked_sandboxes == 0 && final_pumiced.child_processes <= baseline_pumiced.child_processes;
    let rss_drift_ok = config
        .max_rss_drift_kib
        .is_none_or(|max| rss_drift_kib <= max);
    let pss_drift_ok = config
        .max_pss_drift_kib
        .is_none_or(|max| pss_drift_kib <= max);

    let latencies = SoakLatencies {
        fork_ms: LatencyStats::from_samples(merged.fork_ms)?,
        exec_ms: LatencyStats::from_samples(merged.exec_ms)?,
        rollback_ms: LatencyStats::from_samples(merged.rollback_ms)?,
        vmm_rollback_us: LatencyStats::from_samples(merged.vmm_rollback_us)?,
        pty_attach_detach_ms: LatencyStats::from_samples(merged.pty_attach_detach_ms)?,
        workspace_sync_ms: LatencyStats::from_samples(merged.workspace_sync_ms)?,
        destroy_ms: LatencyStats::from_samples(merged.destroy_ms)?,
        iteration_ms: LatencyStats::from_samples(merged.iteration_ms)?,
    };

    let iterations_total = merged.iterations;
    let iterations_per_sec = iterations_total as f64 / elapsed_secs;
    let passed = iterations_total > 0
        && fd_leak_free
        && zombie_free
        && sandbox_cleanup_verified
        && rss_drift_ok
        && pss_drift_ok;

    Ok(SoakReport {
        firecracker_bin: firecracker_bin.display().to_string(),
        pumiced_bin: pumiced_bin.display().to_string(),
        assets_dir: assets_dir.display().to_string(),
        rootfs_fs: resolved.rootfs_fs.to_string(),
        rootfs_path: resolved.rootfs_path.display().to_string(),
        rootfs_size_bytes: resolved.rootfs_size_bytes,
        guest_rootfs_verified,
        host_loadavg_start,
        host_loadavg_end: crate::assets::read_host_loadavg(),
        concurrency: config.concurrency,
        iterations_total,
        elapsed_secs,
        iterations_per_sec,
        baseline_pumiced,
        final_pumiced,
        peak_pumiced_fds,
        peak_rss_kib,
        peak_pss_kib,
        peak_zombies,
        baseline_bench_fds,
        final_bench_fds,
        pumiced_fd_delta,
        bench_fd_delta,
        rss_drift_kib,
        pss_drift_kib,
        leaked_sandboxes,
        leaked_fd_details,
        bench_leaked_fd_details,
        fd_leak_free,
        zombie_free,
        sandbox_cleanup_verified,
        rss_drift_ok,
        pss_drift_ok,
        latencies,
        passed,
    })
}

struct IterationSample {
    fork_ms: f64,
    exec_ms: f64,
    rollback_ms: f64,
    vmm_rollback_us: f64,
    pty_attach_detach_ms: f64,
    workspace_sync_ms: f64,
    destroy_ms: f64,
    iteration_ms: f64,
}

async fn run_single_soak_iteration(
    client: &mut SandboxServiceClient<Channel>,
    checkpoint_id: &str,
    worker_branch: &str,
    worker_idx: usize,
    iter_idx: usize,
    is_warmup: bool,
) -> Result<IterationSample> {
    let iter_t0 = Instant::now();
    let tag = if is_warmup { "warm" } else { "soak" };

    // 1. Fork from C0
    let t_fork = Instant::now();
    let sb = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: checkpoint_id.to_string(),
            name: format!("{tag}-w{worker_idx}-i{iter_idx}"),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await
        .with_context(|| format!("worker {worker_idx} iter {iter_idx} fork failed"))?
        .into_inner()
        .sandbox
        .context("empty ForkSandboxResponse")?;
    let fork_ms = t_fork.elapsed().as_secs_f64() * 1_000.0;

    // Run remaining steps and always attempt cleanup on error so sandboxes never leak on failure.
    let step_res = async {
        // 2. Exec (mutate guest filesystem + memory)
        let t_exec = Instant::now();
        let exec_cmd = format!(
            "dd if=/dev/zero of=/tmp/soak-dirty.bin bs=1M count=1 2>/dev/null && \
             printf 'mutated-{worker_idx}-{iter_idx}\\n' > /workspace/baseline.txt && \
             printf 'ok\\n'"
        );
        let exec_out = run_command_ok(
            client,
            &sb.id,
            vec!["/bin/sh".into(), "-c".into(), exec_cmd],
        )
        .await
        .with_context(|| format!("worker {worker_idx} iter {iter_idx} exec failed"))?;
        if exec_out.trim() != "ok" {
            bail!("unexpected soak exec output: {exec_out:?}");
        }
        let exec_ms = t_exec.elapsed().as_secs_f64() * 1_000.0;

        // 3. In-place rollback + verify guest state restored
        let t_rb = Instant::now();
        let rb = client
            .rollback_sandbox(RollbackSandboxRequest {
                sandbox_id: sb.id.clone(),
            })
            .await
            .with_context(|| format!("worker {worker_idx} iter {iter_idx} rollback failed"))?
            .into_inner();
        let rollback_ms = t_rb.elapsed().as_secs_f64() * 1_000.0;
        let vmm_rollback_us = rb.rollback_us as f64;

        let verify_out = run_command_ok(
            client,
            &sb.id,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "test ! -e /tmp/soak-dirty.bin && cat /workspace/baseline.txt".into(),
            ],
        )
        .await
        .with_context(|| {
            format!("worker {worker_idx} iter {iter_idx} post-rollback check failed")
        })?;
        if verify_out.trim() != "c0-v1" {
            bail!(
                "worker {worker_idx} iter {iter_idx} post-rollback invariance failed: {verify_out:?}"
            );
        }

        // 4. PTY attach / detach / reattach / clean exit
        let t_pty = Instant::now();
        run_pty_attach_detach_cycle(client, &sb.id, worker_idx, iter_idx)
            .await
            .with_context(|| format!("worker {worker_idx} iter {iter_idx} PTY cycle failed"))?;
        let pty_attach_detach_ms = t_pty.elapsed().as_secs_f64() * 1_000.0;

        // 5. Workspace sync (host -> guest -> mutate -> guest -> host CAS)
        let t_ws = Instant::now();
        let push_resp = client
            .sync_workspace_to_sandbox(SyncWorkspaceToSandboxRequest {
                sandbox_id: sb.id.clone(),
                branch: worker_branch.to_string(),
                guest_path: "/workspace/soak".into(),
                full_sync: false,
            })
            .await
            .with_context(|| {
                format!("worker {worker_idx} iter {iter_idx} sync_workspace_to_sandbox failed")
            })?
            .into_inner();
        if push_resp.written_entries == 0 && push_resp.unchanged_entries == 0 {
            bail!("workspace push reported zero entries");
        }

        let ws_cmd = format!(
            "cat /workspace/soak/app.txt >/dev/null && \
             printf 'w{worker_idx}-i{iter_idx}\\n' > /workspace/soak/iter.txt"
        );
        run_command_ok(client, &sb.id, vec!["/bin/sh".into(), "-c".into(), ws_cmd])
            .await
            .with_context(|| {
                format!("worker {worker_idx} iter {iter_idx} guest workspace edit failed")
            })?;

        let pull_resp = client
            .sync_workspace_from_sandbox(SyncWorkspaceFromSandboxRequest {
                sandbox_id: sb.id.clone(),
                branch: worker_branch.to_string(),
                guest_path: "/workspace/soak".into(),
                message: format!("soak w{worker_idx} i{iter_idx}"),
                author: "pumice-bench".into(),
            })
            .await
            .with_context(|| {
                format!("worker {worker_idx} iter {iter_idx} sync_workspace_from_sandbox failed")
            })?
            .into_inner();
        if pull_resp.file_count == 0 {
            bail!("workspace pull reported 0 files");
        }
        let workspace_sync_ms = t_ws.elapsed().as_secs_f64() * 1_000.0;

        Ok::<(f64, f64, f64, f64, f64), anyhow::Error>((
            exec_ms,
            rollback_ms,
            vmm_rollback_us,
            pty_attach_detach_ms,
            workspace_sync_ms,
        ))
    }
    .await;

    // 6. Destroy sandbox (even if a step failed, clean up before propagating the error).
    let t_destroy = Instant::now();
    let rm_res = client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb.id.clone(),
            force: step_res.is_err(),
        })
        .await;
    let destroy_ms = t_destroy.elapsed().as_secs_f64() * 1_000.0;

    let (exec_ms, rollback_ms, vmm_rollback_us, pty_attach_detach_ms, workspace_sync_ms) =
        step_res?;
    rm_res.with_context(|| format!("worker {worker_idx} iter {iter_idx} destroy failed"))?;

    Ok(IterationSample {
        fork_ms,
        exec_ms,
        rollback_ms,
        vmm_rollback_us,
        pty_attach_detach_ms,
        workspace_sync_ms,
        destroy_ms,
        iteration_ms: iter_t0.elapsed().as_secs_f64() * 1_000.0,
    })
}

async fn run_pty_attach_detach_cycle(
    client: &mut SandboxServiceClient<Channel>,
    sandbox_id: &str,
    worker_idx: usize,
    iter_idx: usize,
) -> Result<()> {
    let session_id = format!("soak-w{worker_idx}-i{iter_idx}");

    // Attach #1: spawn persistent named `/bin/sh` PTY session.
    let (tx1, rx1) = mpsc::channel::<RunInteractiveRequest>(16);
    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sandbox_id.to_string(),
            argv: vec!["/bin/sh".into()],
            env: HashMap::new(),
            cwd: "/".into(),
            timeout_ms: 15_000,
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
                session_id: session_id.clone(),
                detach_on_disconnect: true,
                replay_bytes: 0,
            }),
        })),
    })
    .await
    .context("PTY start send failed")?;

    let mut events1 = client
        .run_interactive(ReceiverStream::new(rx1))
        .await
        .context("PTY run_interactive start failed")?
        .into_inner();

    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"export SOAK_PTY=alive42; echo BEFORE'_'DETACH\n".to_vec(),
        )),
    })
    .await
    .context("PTY stdin send failed")?;

    let mut out1 = String::new();
    let deadline1 = tokio::time::Instant::now() + SOAK_STEP_TIMEOUT;
    while !out1.contains("BEFORE_DETACH") {
        let rem = deadline1.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("timed out waiting for BEFORE_DETACH (out1={out1:?})");
        }
        let ev = tokio::time::timeout(rem, events1.next())
            .await
            .context("timed out reading PTY attach #1 stream")?
            .context("PTY attach #1 stream ended early")?
            .context("PTY attach #1 stream gRPC error")?;
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            out1.push_str(&String::from_utf8_lossy(&b));
        }
    }

    // Detach: drop gRPC stream & sender, then wait until daemon marks session Detached.
    drop(events1);
    drop(tx1);

    let detach_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_detached = false;
    while tokio::time::Instant::now() < detach_deadline {
        let sessions = client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: sandbox_id.to_string(),
            })
            .await?
            .into_inner()
            .sessions;
        if sessions
            .iter()
            .any(|s| s.session_id == session_id && s.state == PtySessionState::Detached as i32)
        {
            saw_detached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !saw_detached {
        bail!("PTY session {session_id} did not transition to Detached");
    }

    // Reattach: verify scrollback replay + persisted env var, then exit 0 cleanly.
    let (tx2, rx2) = mpsc::channel::<RunInteractiveRequest>(16);
    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sandbox_id.to_string(),
            argv: Vec::new(),
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 15_000,
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: String::new(),
                session_id: session_id.clone(),
                detach_on_disconnect: true,
                replay_bytes: 4096,
            }),
        })),
    })
    .await
    .context("PTY reattach send failed")?;

    let mut events2 = client
        .run_interactive(ReceiverStream::new(rx2))
        .await
        .context("PTY run_interactive reattach failed")?
        .into_inner();

    let mut replayed = String::new();
    let deadline2 = tokio::time::Instant::now() + SOAK_STEP_TIMEOUT;
    while !replayed.contains("BEFORE_DETACH") {
        let rem = deadline2.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("timed out waiting for PTY scrollback replay (got={replayed:?})");
        }
        let ev = tokio::time::timeout(rem, events2.next())
            .await
            .context("timed out reading PTY replay")?
            .context("PTY reattach stream ended during replay")?
            .context("PTY reattach stream error during replay")?;
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            replayed.push_str(&String::from_utf8_lossy(&b));
        }
    }

    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"echo REATTACH_$SOAK_PTY; exit 0\n".to_vec(),
        )),
    })
    .await
    .context("PTY reattach stdin send failed")?;

    let mut out2 = String::new();
    let mut exit_code = None;
    while let Some(ev) = tokio::time::timeout(SOAK_STEP_TIMEOUT, events2.next())
        .await
        .context("timed out waiting for PTY exit")?
    {
        match ev?.event {
            Some(run_command_event::Event::Stdout(b)) => {
                out2.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => {
                exit_code = Some(ex.exit_code);
                break;
            }
            _ => {}
        }
    }
    drop(events2);
    drop(tx2);

    if exit_code != Some(0) || !out2.contains("REATTACH_alive42") {
        bail!("PTY reattach validation failed: exit_code={exit_code:?} out2={out2:?}");
    }

    Ok(())
}

pub(crate) fn print_soak_report(r: &SoakReport) {
    let status = |ok: bool| if ok { "PASS" } else { "FAIL" };
    println!();
    println!(
        "=== Pumice Concurrent Soak Benchmark Report [{}] ===",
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
        "Workload    : concurrency={}, iterations={}, elapsed={:.2}s ({:.2} iter/s)",
        r.concurrency, r.iterations_total, r.elapsed_secs, r.iterations_per_sec
    );
    println!(
        "Host loadavg: start=[{}] | end=[{}]",
        r.host_loadavg_start, r.host_loadavg_end
    );
    println!();
    println!("| Phase | n | p50 | p95 | p99 | min / max |");
    println!("| --- | --- | --- | --- | --- | --- |");
    for (name, stats, unit) in [
        ("Fork", &r.latencies.fork_ms, "ms"),
        ("Exec", &r.latencies.exec_ms, "ms"),
        ("Rollback (gRPC)", &r.latencies.rollback_ms, "ms"),
        ("PTY attach/detach", &r.latencies.pty_attach_detach_ms, "ms"),
        ("Workspace sync", &r.latencies.workspace_sync_ms, "ms"),
        ("Destroy", &r.latencies.destroy_ms, "ms"),
        ("Full loop iteration", &r.latencies.iteration_ms, "ms"),
    ] {
        println!(
            "| {name} | {} | {:.3} {unit} | {:.3} {unit} | {:.3} {unit} | {:.3} / {:.3} {unit} |",
            stats.count, stats.p50, stats.p95, stats.p99, stats.min, stats.max
        );
    }
    println!(
        "| Rollback (VMM) | {} | {:.1} us | {:.1} us | {:.1} us | {:.1} / {:.1} us |",
        r.latencies.vmm_rollback_us.count,
        r.latencies.vmm_rollback_us.p50,
        r.latencies.vmm_rollback_us.p95,
        r.latencies.vmm_rollback_us.p99,
        r.latencies.vmm_rollback_us.min,
        r.latencies.vmm_rollback_us.max
    );

    println!();
    println!("| Resource / Leak Check | Baseline | Final (Peak) | Delta / Drift | Status |");
    println!("| --- | --- | --- | --- | --- |");
    println!(
        "| pumiced open FDs | {} | {} (peak {}) | {:+} | {} |",
        r.baseline_pumiced.open_fds,
        r.final_pumiced.open_fds,
        r.peak_pumiced_fds,
        r.pumiced_fd_delta,
        status(r.pumiced_fd_delta <= 0),
    );
    println!(
        "| bench open FDs | {} | {} | {:+} | {} |",
        r.baseline_bench_fds,
        r.final_bench_fds,
        r.bench_fd_delta,
        status(r.bench_fd_delta <= 0),
    );
    println!(
        "| pumiced RSS | {} KiB | {} KiB (peak {} KiB) | {:+} KiB | {} |",
        r.baseline_pumiced.rss_kib,
        r.final_pumiced.rss_kib,
        r.peak_rss_kib,
        r.rss_drift_kib,
        status(r.rss_drift_ok),
    );
    println!(
        "| pumiced PSS | {} KiB | {} KiB (peak {} KiB) | {:+} KiB | {} |",
        r.baseline_pumiced.pss_kib,
        r.final_pumiced.pss_kib,
        r.peak_pss_kib,
        r.pss_drift_kib,
        status(r.pss_drift_ok),
    );
    println!(
        "| Zombie child processes | {} | {} (peak {}) | {} | {} |",
        r.baseline_pumiced.zombie_processes,
        r.final_pumiced.zombie_processes,
        r.peak_zombies,
        r.final_pumiced.zombie_processes,
        status(r.zombie_free),
    );
    println!(
        "| pumiced child processes | {} | {} | {:+} | {} |",
        r.baseline_pumiced.child_processes,
        r.final_pumiced.child_processes,
        signed_delta_usize(
            r.final_pumiced.child_processes,
            r.baseline_pumiced.child_processes
        ),
        status(r.final_pumiced.child_processes <= r.baseline_pumiced.child_processes),
    );
    println!(
        "| Leaked sandboxes | 0 | {} | {} | {} |",
        r.leaked_sandboxes,
        r.leaked_sandboxes,
        status(r.sandbox_cleanup_verified),
    );
    if !r.leaked_fd_details.is_empty() {
        println!();
        println!("Leaked pumiced FDs:");
        for fd in &r.leaked_fd_details {
            println!("  fd={} -> {}", fd.fd, fd.target);
        }
    }
    if !r.bench_leaked_fd_details.is_empty() {
        println!();
        println!("Leaked bench FDs:");
        for fd in &r.bench_leaked_fd_details {
            println!("  fd={} -> {}", fd.fd, fd.target);
        }
    }
    println!();
    println!(
        "SOAK OVERALL ({}): {}",
        r.rootfs_fs,
        if r.passed { "PASSED" } else { "FAILED" }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let line = "4210 (tokio (worker 1)) Z 1001 4210 1001 0 -1 4194304 0 0 0 0 0 0 0 0 20 0";
        let (state, ppid) = parse_proc_stat_state_and_ppid(line).unwrap();
        assert_eq!(state, 'Z');
        assert_eq!(ppid, 1001);

        let running = "99 (pumiced) S 1 99 99 0 -1 4194304";
        let (state2, ppid2) = parse_proc_stat_state_and_ppid(running).unwrap();
        assert_eq!(state2, 'S');
        assert_eq!(ppid2, 1);
    }

    #[test]
    fn collect_zombie_descendants_finds_direct_and_nested_zombies_only() {
        let table = vec![
            (100, 1, 'S'),   // pumiced
            (101, 100, 'S'), // live firecracker child
            (102, 100, 'Z'), // direct zombie under pumiced
            (103, 101, 'Z'), // nested zombie under firecracker
            (999, 500, 'Z'), // unrelated zombie on host
        ];
        let zombies = collect_zombie_descendants_from_table(&[100], &table);
        assert_eq!(zombies, vec![(102, 100), (103, 101)]);
    }

    #[test]
    fn diff_fd_targets_detects_new_and_reassigned_fds() {
        let before = BTreeMap::from([
            ("0".into(), "/dev/null".into()),
            ("3".into(), "socket:[100]".into()),
        ]);
        let after = BTreeMap::from([
            ("0".into(), "/dev/null".into()),
            ("3".into(), "socket:[200]".into()),
            ("4".into(), "anon_inode:[eventfd]".into()),
        ]);
        let diff = diff_fd_targets(&before, &after);
        assert_eq!(diff.len(), 2);
        assert_eq!(diff[0].fd, "3");
        assert_eq!(diff[0].target, "socket:[200]");
        assert_eq!(diff[1].fd, "4");
        assert_eq!(diff[1].target, "anon_inode:[eventfd]");
    }

    #[test]
    fn self_fd_and_smaps_helpers_work_on_current_linux_process() {
        let pid = std::process::id();
        let fds = count_open_fds(pid).unwrap();
        assert!(fds >= 3);
        let targets = snapshot_fd_targets(pid).unwrap();
        assert!(targets.len() >= 3);
        let smaps = read_smaps_rollup(pid).unwrap();
        assert!(smaps.rss_kib > 0);
        assert!(smaps.pss_kib > 0);
        let zombies = find_zombie_descendants(&[pid]).unwrap();
        assert!(zombies.is_empty());
    }
}

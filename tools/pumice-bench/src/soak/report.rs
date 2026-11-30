//! Soak report data structures and human-readable summary table printer.

use serde::Serialize;

use super::proc_stats::{LeakedFdInfo, ProcResourceSnapshot, signed_delta_usize};
use crate::assets::HostEnv;
use crate::gates::LatencyStats;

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
    pub vmm_bin: String,
    pub pumiced_bin: String,
    pub assets_dir: String,
    pub rootfs_fs: String,
    pub rootfs_path: String,
    pub rootfs_size_bytes: u64,
    pub guest_rootfs_verified: String,
    pub host_env: HostEnv,
    pub host_loadavg_start: String,
    pub host_loadavg_end: String,
    pub host_contended: bool,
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

pub(crate) fn print_soak_report(r: &SoakReport) {
    let status = |ok: bool| if ok { "PASS" } else { "FAIL" };
    println!();
    println!(
        "=== Pumice Concurrent Soak Benchmark Report [{}] ===",
        r.rootfs_fs
    );
    println!("VMM         : {} (default seccomp)", r.vmm_bin);
    println!("Assets      : {}", r.assets_dir);
    println!(
        "Rootfs      : {} ({} MiB, fs={}, guest_verified={})",
        r.rootfs_path,
        r.rootfs_size_bytes / (1024 * 1024),
        r.rootfs_fs,
        r.guest_rootfs_verified
    );
    println!(
        "Host        : {} / Linux {} / {} ({} CPUs, halt_poll_ns={})",
        r.host_env.arch,
        r.host_env.kernel_release,
        r.host_env.cpu_model,
        r.host_env.logical_cpus,
        r.host_env
            .kvm_halt_poll_ns
            .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
    );
    println!(
        "Workload    : concurrency={}, iterations={}, elapsed={:.2}s ({:.2} iter/s)",
        r.concurrency, r.iterations_total, r.elapsed_secs, r.iterations_per_sec
    );
    let load_tag = if r.host_contended {
        "CONTENDED (gates remain strict; re-run on a quiet host for baseline numbers)"
    } else {
        "QUIET"
    };
    println!(
        "Host loadavg: start=[{}] | end=[{}] ({load_tag})",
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

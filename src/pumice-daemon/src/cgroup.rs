//! Host-side Linux cgroup v2 per-sandbox resource governance (`cpu.max`, `memory.max`,
//! optional `io.max`), with structured diagnostics and graceful degradation in restricted or
//! unprivileged container environments (such as LXC without writable `/sys/fs/cgroup` delegation).

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

/// Default Linux cgroup v2 unified hierarchy mount point.
pub const DEFAULT_CGROUP_MOUNT: &str = "/sys/fs/cgroup";
/// Default procfs file reporting the current process's cgroup v2 path (`0::<path>`).
pub const DEFAULT_PROC_CGROUP_PATH: &str = "/proc/self/cgroup";
/// Default CFS quota period (`100 ms`) used for `cpu.max`.
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;
/// Base host memory overhead headroom (128 MiB) added on top of guest RAM for `memory.max` so
/// Firecracker VMM allocations, VirtioConsole buffers, and mmapped rootfs pages do not trigger
/// spurious cgroup OOM kills.
pub const DEFAULT_VMM_MEMORY_OVERHEAD_BYTES: u64 = 128 * 1024 * 1024;

const ENV_CGROUP_ROOT: &str = "PUMICE_CGROUP_ROOT";
const ENV_CGROUP_IO_RBPS: &str = "PUMICE_CGROUP_IO_RBPS";
const ENV_CGROUP_IO_WBPS: &str = "PUMICE_CGROUP_IO_WBPS";
const ENV_CGROUP_IO_RIOPS: &str = "PUMICE_CGROUP_IO_RIOPS";
const ENV_CGROUP_IO_WIOPS: &str = "PUMICE_CGROUP_IO_WIOPS";
const ENV_CGROUP_MEM_OVERHEAD_MIB: &str = "PUMICE_CGROUP_MEMORY_OVERHEAD_MIB";

const LABEL_IO_RBPS: &str = "pumice.cgroup.io.rbps";
const LABEL_IO_WBPS: &str = "pumice.cgroup.io.wbps";
const LABEL_IO_RIOPS: &str = "pumice.cgroup.io.riops";
const LABEL_IO_WIOPS: &str = "pumice.cgroup.io.wiops";
const LABEL_MEM_OVERHEAD_MIB: &str = "pumice.cgroup.memory_overhead_mib";
const DAEMON_LEAF_CGROUP: &str = "pumice-daemon";
const SYS_DEV_BLOCK_DIR: &str = "/sys/dev/block";

/// Serializes one-time `cgroup.subtree_control` + daemon leaf migration across concurrent sandboxes.
static CGROUP_SUBTREE_LOCK: Mutex<()> = Mutex::new(());

/// Delegation state reported by [`CgroupGovernor::probe_diagnostics`] and `doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupDelegationState {
    /// Unified cgroup v2 delegation is writable and at least one core controller (`cpu` or
    /// `memory`) can be enforced on per-sandbox child cgroups.
    Writable,
    /// Cgroup v2 is mounted, but delegation or required controllers are restricted (for example
    /// inside an unprivileged LXC container or non-delegated systemd scope).
    DegradedReadOnlyOrRestricted,
    /// Unified cgroup v2 hierarchy is absent or `/proc/self/cgroup` does not expose a `0::` path.
    Unavailable,
}

/// Structured host cgroup v2 readiness diagnostics exposed by `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupDiagnostics {
    pub state: CgroupDelegationState,
    pub cgroup_mount: PathBuf,
    pub self_cgroup_path: Option<String>,
    pub delegation_root: Option<PathBuf>,
    pub available_controllers: Vec<String>,
    pub delegated_controllers: Vec<String>,
    pub cpu_enforced: bool,
    pub memory_enforced: bool,
    pub io_enforced: bool,
    pub in_lxc_container: bool,
    pub reason: Option<String>,
}

/// Optional per-sandbox block I/O limits written to `io.max` when the `io` controller is
/// delegated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CgroupIoLimits {
    /// Explicit `(major, minor)` block device ID; resolved from `device_path` if `None`.
    pub device: Option<(u32, u32)>,
    /// Host path whose backing device `(major, minor)` is inspected via `stat.st_dev`.
    pub device_path: Option<PathBuf>,
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

impl CgroupIoLimits {
    /// Returns `true` when no read/write bandwidth or IOPS cap is configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rbps.is_none() && self.wbps.is_none() && self.riops.is_none() && self.wiops.is_none()
    }

    /// Format a single cgroup v2 `io.max` line for `(major, minor)`.
    #[must_use]
    pub fn format_io_max(&self, major: u32, minor: u32) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut line = format!("{major}:{minor}");
        if let Some(v) = self.rbps {
            line.push_str(&format!(" rbps={v}"));
        }
        if let Some(v) = self.wbps {
            line.push_str(&format!(" wbps={v}"));
        }
        if let Some(v) = self.riops {
            line.push_str(&format!(" riops={v}"));
        }
        if let Some(v) = self.wiops {
            line.push_str(&format!(" wiops={v}"));
        }
        line.push('\n');
        Some(line)
    }
}

/// Resource governance limits derived from a sandbox's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCgroupLimits {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub cpu_period_us: u64,
    pub memory_overhead_bytes: Option<u64>,
    pub io: Option<CgroupIoLimits>,
}

impl SandboxCgroupLimits {
    /// Derive cgroup v2 limits from sandbox vCPU/RAM settings, optional sandbox labels, and
    /// optional backing storage paths.
    #[must_use]
    pub fn from_sandbox_config(
        vcpu_count: u32,
        mem_size_mib: u32,
        labels: &HashMap<String, String>,
        disk_path: Option<&Path>,
        fallback_io_path: Option<&Path>,
    ) -> Self {
        let memory_overhead_bytes =
            parse_u64_label_or_env(labels, LABEL_MEM_OVERHEAD_MIB, ENV_CGROUP_MEM_OVERHEAD_MIB)
                .map(|mib| mib.saturating_mul(1024 * 1024));

        let io_limits = CgroupIoLimits {
            device: None,
            device_path: disk_path
                .map(Path::to_path_buf)
                .or_else(|| fallback_io_path.map(Path::to_path_buf)),
            rbps: parse_u64_label_or_env(labels, LABEL_IO_RBPS, ENV_CGROUP_IO_RBPS),
            wbps: parse_u64_label_or_env(labels, LABEL_IO_WBPS, ENV_CGROUP_IO_WBPS),
            riops: parse_u64_label_or_env(labels, LABEL_IO_RIOPS, ENV_CGROUP_IO_RIOPS),
            wiops: parse_u64_label_or_env(labels, LABEL_IO_WIOPS, ENV_CGROUP_IO_WIOPS),
        };

        Self {
            vcpu_count,
            mem_size_mib,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_overhead_bytes,
            io: (!io_limits.is_empty()).then_some(io_limits),
        }
    }

    /// Format the `cpu.max` string (`"<quota_us> <period_us>\n"`), or `None` if `vcpu_count == 0`.
    #[must_use]
    pub fn cpu_max_value(&self) -> Option<String> {
        if self.vcpu_count == 0 {
            return None;
        }
        let period = self.cpu_period_us.max(1_000);
        let quota = u64::from(self.vcpu_count).saturating_mul(period);
        Some(format!("{quota} {period}\n"))
    }

    /// Compute `memory.max` in bytes (`guest_ram + VMM overhead`), or `None` if `mem_size_mib == 0`.
    #[must_use]
    pub fn memory_max_bytes(&self) -> Option<u64> {
        if self.mem_size_mib == 0 {
            return None;
        }
        let guest_bytes = u64::from(self.mem_size_mib).saturating_mul(1024 * 1024);
        let overhead = self
            .memory_overhead_bytes
            .unwrap_or_else(|| DEFAULT_VMM_MEMORY_OVERHEAD_BYTES.saturating_add(guest_bytes / 8));
        Some(guest_bytes.saturating_add(overhead))
    }
}

/// Result of attempting to apply per-sandbox cgroup v2 limits to a VMM process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupApplyReport {
    pub sandbox_id: String,
    pub pid: u32,
    pub state: CgroupDelegationState,
    pub cgroup_dir: Option<PathBuf>,
    pub cpu_max_written: Option<String>,
    pub memory_max_written: Option<u64>,
    pub io_max_written: Option<String>,
    pub enrolled_pid: bool,
    pub warnings: Vec<String>,
    pub degraded_reason: Option<String>,
}

/// RAII handle owning a per-sandbox cgroup v2 directory (`rmdir` cleanup on destroy/drop).
#[derive(Debug)]
pub struct SandboxCgroupGuard {
    dir: Option<PathBuf>,
}

impl SandboxCgroupGuard {
    /// Path to the active per-sandbox cgroup directory, if still owned.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Remove the per-sandbox cgroup directory synchronously (single best-effort attempt).
    pub fn cleanup_now(&mut self) -> io::Result<()> {
        let Some(dir) = self.dir.take() else {
            return Ok(());
        };
        remove_empty_cgroup_dir(&dir)
    }

    /// Remove the per-sandbox cgroup directory after child reaping, retrying briefly on `EBUSY`
    /// while the kernel drains `cgroup.procs`.
    pub async fn cleanup_async(&mut self) -> io::Result<()> {
        let Some(dir) = self.dir.take() else {
            return Ok(());
        };
        for attempt in 0..6 {
            match remove_empty_cgroup_dir(&dir) {
                Ok(()) => return Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt < 5 => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

impl Drop for SandboxCgroupGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let _ = remove_empty_cgroup_dir(&dir);
        }
    }
}

/// Host cgroup v2 governance coordinator.
#[derive(Debug, Clone)]
pub struct CgroupGovernor {
    cgroup_mount: PathBuf,
    proc_cgroup_path: PathBuf,
    root_override: Option<PathBuf>,
}

impl Default for CgroupGovernor {
    fn default() -> Self {
        Self::open_default()
    }
}

impl CgroupGovernor {
    /// Construct a governor targeting the host `/sys/fs/cgroup` and `/proc/self/cgroup`
    /// (honoring `PUMICE_CGROUP_ROOT` if set).
    #[must_use]
    pub fn open_default() -> Self {
        let root_override = env::var(ENV_CGROUP_ROOT)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            cgroup_mount: PathBuf::from(DEFAULT_CGROUP_MOUNT),
            proc_cgroup_path: PathBuf::from(DEFAULT_PROC_CGROUP_PATH),
            root_override,
        }
    }

    /// Construct a governor with explicit filesystem paths (primarily for unit/integration tests).
    #[must_use]
    pub fn with_paths(
        cgroup_mount: impl Into<PathBuf>,
        proc_cgroup_path: impl Into<PathBuf>,
        root_override: Option<PathBuf>,
    ) -> Self {
        Self {
            cgroup_mount: cgroup_mount.into(),
            proc_cgroup_path: proc_cgroup_path.into(),
            root_override,
        }
    }

    /// Probe host cgroup v2 readiness without mutating process membership or leaving probe dirs.
    #[must_use]
    pub fn probe_diagnostics(&self) -> CgroupDiagnostics {
        let in_lxc_container = detect_lxc_container(&self.cgroup_mount);
        let root_controllers_path = self.cgroup_mount.join("cgroup.controllers");
        if !root_controllers_path.exists() {
            return CgroupDiagnostics {
                state: CgroupDelegationState::Unavailable,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path: None,
                delegation_root: None,
                available_controllers: Vec::new(),
                delegated_controllers: Vec::new(),
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "cgroup v2 unified hierarchy not detected at {} (missing cgroup.controllers)",
                    self.cgroup_mount.display()
                )),
            };
        }

        let self_cgroup_path = match self.resolve_self_cgroup_path() {
            Ok(p) => p,
            Err(reason) => {
                return CgroupDiagnostics {
                    state: CgroupDelegationState::Unavailable,
                    cgroup_mount: self.cgroup_mount.clone(),
                    self_cgroup_path: None,
                    delegation_root: None,
                    available_controllers: Vec::new(),
                    delegated_controllers: Vec::new(),
                    cpu_enforced: false,
                    memory_enforced: false,
                    io_enforced: false,
                    in_lxc_container,
                    reason: Some(reason),
                };
            }
        };

        let candidate_root = self.candidate_root(self_cgroup_path.as_deref());
        let available_controllers =
            read_controller_list(&candidate_root.join("cgroup.controllers")).unwrap_or_default();
        let delegated_controllers =
            read_controller_list(&candidate_root.join("cgroup.subtree_control"))
                .unwrap_or_default();

        if available_controllers.is_empty() && !candidate_root.join("cgroup.controllers").exists() {
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root.clone()),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "cgroup delegation directory {} is inaccessible or missing cgroup.controllers{}",
                    candidate_root.display(),
                    lxc_suffix(in_lxc_container)
                )),
            };
        }

        // Non-destructive write probe: verify we can create & immediately remove a child dir.
        let probe_dir = candidate_root.join(format!(".pumice-probe-{}", std::process::id()));
        if let Err(err) = fs::create_dir(&probe_dir) {
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root.clone()),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "cgroup delegation directory {} is not writable ({err}){}",
                    candidate_root.display(),
                    lxc_suffix(in_lxc_container)
                )),
            };
        }
        let _ = fs::remove_dir(&probe_dir);

        let has_cpu_avail = available_controllers.iter().any(|c| c == "cpu");
        let has_mem_avail = available_controllers.iter().any(|c| c == "memory");
        if !has_cpu_avail && !has_mem_avail {
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "neither `cpu` nor `memory` controller is available in cgroup.controllers{}",
                    lxc_suffix(in_lxc_container)
                )),
            };
        }

        let has_cpu_sub = delegated_controllers.iter().any(|c| c == "cpu");
        let has_mem_sub = delegated_controllers.iter().any(|c| c == "memory");
        let has_io_sub = delegated_controllers.iter().any(|c| c == "io");
        let has_io_avail = available_controllers.iter().any(|c| c == "io");

        let subtree_path = candidate_root.join("cgroup.subtree_control");
        let subtree_writable = OpenOptions::new().write(true).open(&subtree_path).is_ok();
        let procs = read_procs(&candidate_root.join("cgroup.procs")).unwrap_or_default();
        let self_pid = std::process::id();
        let can_enable_subtree = subtree_writable
            && (candidate_root == self.cgroup_mount
                || procs.is_empty()
                || procs
                    .iter()
                    .all(|&p| p == self_pid || is_direct_child_of(p, self_pid)));

        let cpu_enforced = has_cpu_sub || (has_cpu_avail && can_enable_subtree);
        let memory_enforced = has_mem_sub || (has_mem_avail && can_enable_subtree);
        let io_enforced = has_io_sub || (has_io_avail && can_enable_subtree);

        if !cpu_enforced && !memory_enforced {
            let detail = if !subtree_writable {
                format!(
                    "cgroup.subtree_control at {} is not writable",
                    subtree_path.display()
                )
            } else {
                format!(
                    "cgroup.subtree_control at {} cannot enable controllers while other processes occupy cgroup.procs (EBUSY)",
                    subtree_path.display()
                )
            };
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!("{detail}{}", lxc_suffix(in_lxc_container))),
            };
        }

        CgroupDiagnostics {
            state: CgroupDelegationState::Writable,
            cgroup_mount: self.cgroup_mount.clone(),
            self_cgroup_path,
            delegation_root: Some(candidate_root),
            available_controllers,
            delegated_controllers,
            cpu_enforced,
            memory_enforced,
            io_enforced,
            in_lxc_container,
            reason: None,
        }
    }

    /// Create a per-sandbox cgroup directory, write `cpu.max`, `memory.max`, and optional `io.max`,
    /// and enroll `pid` in `cgroup.procs`. Degrades gracefully on restricted hosts without erroring.
    #[must_use]
    pub fn apply_for_pid(
        &self,
        pid: u32,
        sandbox_id: &str,
        limits: &SandboxCgroupLimits,
    ) -> (Option<SandboxCgroupGuard>, CgroupApplyReport) {
        let in_lxc = detect_lxc_container(&self.cgroup_mount);
        let mut report = CgroupApplyReport {
            sandbox_id: sandbox_id.to_string(),
            pid,
            state: CgroupDelegationState::Unavailable,
            cgroup_dir: None,
            cpu_max_written: None,
            memory_max_written: None,
            io_max_written: None,
            enrolled_pid: false,
            warnings: Vec::new(),
            degraded_reason: None,
        };

        if !self.cgroup_mount.join("cgroup.controllers").exists() {
            report.degraded_reason = Some(format!(
                "cgroup v2 unified hierarchy not detected at {}",
                self.cgroup_mount.display()
            ));
            return (None, report);
        }

        let self_cgroup_path = match self.resolve_self_cgroup_path() {
            Ok(p) => p,
            Err(reason) => {
                report.degraded_reason = Some(reason);
                return (None, report);
            }
        };

        let delegation_root = self.candidate_root(self_cgroup_path.as_deref());
        let Ok(available) = read_controller_list(&delegation_root.join("cgroup.controllers"))
        else {
            report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
            report.degraded_reason = Some(format!(
                "cgroup delegation directory {} is inaccessible{}",
                delegation_root.display(),
                lxc_suffix(in_lxc)
            ));
            return (None, report);
        };

        let mut want_controllers: Vec<&str> = Vec::new();
        if available.iter().any(|c| c == "cpu") {
            want_controllers.push("cpu");
        }
        if available.iter().any(|c| c == "memory") {
            want_controllers.push("memory");
        }
        if limits.io.as_ref().is_some_and(|io| !io.is_empty())
            && available.iter().any(|c| c == "io")
        {
            want_controllers.push("io");
        }

        let _subtree_guard = CGROUP_SUBTREE_LOCK.lock().ok();
        let mut subtree = read_controller_list(&delegation_root.join("cgroup.subtree_control"))
            .unwrap_or_default();
        let missing: Vec<&str> = want_controllers
            .iter()
            .copied()
            .filter(|c| !subtree.iter().any(|s| s == c))
            .collect();

        if !missing.is_empty() {
            let subtree_path = delegation_root.join("cgroup.subtree_control");
            let self_pid = std::process::id();

            // In cgroup v2, non-root cgroups cannot mix internal processes and enabled domain
            // controllers (`EBUSY`), and enabling a threaded controller like `+cpu` alone before
            // moving processes converts the cgroup to `domain threaded` (making child cgroups
            // `domain invalid`). Migrate our processes to `pumice-daemon` FIRST while the parent
            // is still a clean `domain` cgroup.
            let mut ready_for_subtree = delegation_root == self.cgroup_mount;
            if !ready_for_subtree {
                let procs = read_procs(&delegation_root.join("cgroup.procs")).unwrap_or_default();
                if procs.is_empty() {
                    ready_for_subtree = true;
                } else if procs
                    .iter()
                    .all(|&p| p == self_pid || p == pid || is_direct_child_of(p, self_pid))
                {
                    let daemon_dir = delegation_root.join(DAEMON_LEAF_CGROUP);
                    if fs::create_dir(&daemon_dir).is_ok() || daemon_dir.is_dir() {
                        let daemon_procs = daemon_dir.join("cgroup.procs");
                        let mut moved_all = true;
                        for proc_pid in procs {
                            match write_cgroup_file(&daemon_procs, &format!("{proc_pid}\n")) {
                                Ok(()) => {}
                                Err(err)
                                    if err.raw_os_error() == Some(libc::ESRCH)
                                        || err.kind() == io::ErrorKind::NotFound => {}
                                Err(_) => {
                                    moved_all = false;
                                    break;
                                }
                            }
                        }
                        if moved_all {
                            ready_for_subtree = true;
                        } else {
                            let _ = remove_empty_cgroup_dir(&daemon_dir);
                        }
                    }
                }
            }

            if ready_for_subtree {
                let batch_enable = missing
                    .iter()
                    .map(|c| format!("+{c}"))
                    .collect::<Vec<_>>()
                    .join(" ")
                    + "\n";
                if write_cgroup_file(&subtree_path, &batch_enable).is_err() {
                    for ctrl in &missing {
                        if let Err(err) = write_cgroup_file(&subtree_path, &format!("+{ctrl}\n")) {
                            report.warnings.push(format!(
                                "failed to enable `+{ctrl}` in {}: {err}",
                                subtree_path.display()
                            ));
                        }
                    }
                }
            }

            subtree = read_controller_list(&delegation_root.join("cgroup.subtree_control"))
                .unwrap_or_default();
        }
        drop(_subtree_guard);

        let cpu_enabled = subtree.iter().any(|c| c == "cpu");
        let memory_enabled = subtree.iter().any(|c| c == "memory");
        let io_enabled = subtree.iter().any(|c| c == "io");

        if !cpu_enabled && !memory_enabled {
            report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
            report.degraded_reason = Some(format!(
                "neither `cpu` nor `memory` controller is delegated at {}{}",
                delegation_root.display(),
                lxc_suffix(in_lxc)
            ));
            return (None, report);
        }

        let sandbox_dir = match create_unique_sandbox_cgroup_dir(&delegation_root, sandbox_id, pid)
        {
            Ok(dir) => dir,
            Err(err) => {
                report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
                report.degraded_reason = Some(format!(
                    "failed to create per-sandbox cgroup under {}: {err}{}",
                    delegation_root.display(),
                    lxc_suffix(in_lxc)
                ));
                return (None, report);
            }
        };

        if cpu_enabled && let Some(cpu_max) = limits.cpu_max_value() {
            match write_cgroup_file(&sandbox_dir.join("cpu.max"), &cpu_max) {
                Ok(()) => report.cpu_max_written = Some(cpu_max.trim_end().to_string()),
                Err(err) => report
                    .warnings
                    .push(format!("failed to write cpu.max: {err}")),
            }
        } else if !cpu_enabled {
            report
                .warnings
                .push("cpu controller not delegated; skipping cpu.max".to_string());
        }

        if memory_enabled && let Some(mem_max) = limits.memory_max_bytes() {
            match write_cgroup_file(&sandbox_dir.join("memory.max"), &format!("{mem_max}\n")) {
                Ok(()) => report.memory_max_written = Some(mem_max),
                Err(err) => report
                    .warnings
                    .push(format!("failed to write memory.max: {err}")),
            }
        } else if !memory_enabled {
            report
                .warnings
                .push("memory controller not delegated; skipping memory.max".to_string());
        }

        if let Some(ref io) = limits.io
            && !io.is_empty()
        {
            if !io_enabled {
                report
                    .warnings
                    .push("io controller not delegated; skipping io.max".to_string());
            } else {
                let dev = io.device.or_else(|| {
                    io.device_path
                        .as_deref()
                        .and_then(|p| resolve_block_device_major_minor(p).ok())
                });
                match dev {
                    Some((0, minor)) => {
                        report.warnings.push(format!(
                            "backing filesystem device 0:{minor} is virtual; skipping io.max"
                        ));
                    }
                    Some((major, minor)) => {
                        if let Some(line) = io.format_io_max(major, minor) {
                            match write_cgroup_file(&sandbox_dir.join("io.max"), &line) {
                                Ok(()) => {
                                    report.io_max_written = Some(line.trim_end().to_string());
                                }
                                Err(err) => report.warnings.push(format!(
                                    "failed to write io.max for {major}:{minor}: {err}"
                                )),
                            }
                        }
                    }
                    None => report.warnings.push(
                        "io limits configured but backing block device major:minor could not be resolved"
                            .to_string(),
                    ),
                }
            }
        }

        if let Err(err) = write_cgroup_file(&sandbox_dir.join("cgroup.procs"), &format!("{pid}\n"))
        {
            let _ = remove_empty_cgroup_dir(&sandbox_dir);
            report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
            report.degraded_reason = Some(format!(
                "failed to enroll VMM PID {pid} into {}: {err}{}",
                sandbox_dir.join("cgroup.procs").display(),
                lxc_suffix(in_lxc)
            ));
            return (None, report);
        }

        report.state = CgroupDelegationState::Writable;
        report.cgroup_dir = Some(sandbox_dir.clone());
        report.enrolled_pid = true;
        (
            Some(SandboxCgroupGuard {
                dir: Some(sandbox_dir),
            }),
            report,
        )
    }

    fn resolve_self_cgroup_path(&self) -> Result<Option<String>, String> {
        if self.root_override.is_some() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&self.proc_cgroup_path)
            .map_err(|err| format!("failed to read {}: {err}", self.proc_cgroup_path.display()))?;
        parse_cgroup_v2_self_path(&raw).map(Some).ok_or_else(|| {
            format!(
                "no unified cgroup v2 (`0::`) entry found in {}",
                self.proc_cgroup_path.display()
            )
        })
    }

    fn candidate_root(&self, self_cgroup_path: Option<&str>) -> PathBuf {
        if let Some(ref explicit) = self.root_override {
            return explicit.clone();
        }
        let resolved = match self_cgroup_path {
            Some(rel) => {
                let trimmed = rel.trim_start_matches('/');
                if trimmed.is_empty() {
                    self.cgroup_mount.clone()
                } else {
                    self.cgroup_mount.join(trimmed)
                }
            }
            None => self.cgroup_mount.clone(),
        };
        if resolved != self.cgroup_mount
            && resolved.file_name().and_then(|n| n.to_str()) == Some(DAEMON_LEAF_CGROUP)
            && let Some(parent) = resolved.parent()
            && parent.join("cgroup.controllers").exists()
        {
            return parent.to_path_buf();
        }
        resolved
    }
}

/// Convenience helper for `doctor`: probe default host cgroup v2 governance readiness.
#[must_use]
pub fn probe_cgroup_diagnostics() -> CgroupDiagnostics {
    CgroupGovernor::open_default().probe_diagnostics()
}

/// Parse the unified cgroup v2 (`0::<path>`) line from `/proc/self/cgroup` contents.
#[must_use]
pub fn parse_cgroup_v2_self_path(proc_cgroup: &str) -> Option<String> {
    for line in proc_cgroup.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolve the backing `(major, minor)` whole-block-device numbers for `path` via `stat.st_dev`
/// and `/sys/dev/block` (mapping partition devices to their parent block device for `io.max`).
///
/// # Errors
/// Returns an `io::Error` if `path` cannot be `stat`ed.
pub fn resolve_block_device_major_minor(path: &Path) -> io::Result<(u32, u32)> {
    let meta = fs::metadata(path)?;
    let dev = libc::dev_t::from(meta.dev());
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    Ok(resolve_whole_block_device_with_sysfs(
        major,
        minor,
        Path::new(SYS_DEV_BLOCK_DIR),
    ))
}

fn resolve_whole_block_device_with_sysfs(
    major: u32,
    minor: u32,
    sys_dev_block: &Path,
) -> (u32, u32) {
    if major == 0 {
        return (major, minor);
    }
    let dev_dir = sys_dev_block.join(format!("{major}:{minor}"));
    if !dev_dir.join("partition").exists() {
        return (major, minor);
    }
    let parent_dev = dev_dir.join("../dev");
    let Ok(raw) = fs::read_to_string(parent_dev) else {
        return (major, minor);
    };
    let Some((maj_s, min_s)) = raw.trim().split_once(':') else {
        return (major, minor);
    };
    match (maj_s.parse::<u32>(), min_s.parse::<u32>()) {
        (Ok(pmaj), Ok(pmin)) => (pmaj, pmin),
        _ => (major, minor),
    }
}

fn is_direct_child_of(pid: u32, parent_pid: u32) -> bool {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    parse_proc_stat_ppid(&raw) == Some(parent_pid)
}

fn parse_proc_stat_ppid(stat_line: &str) -> Option<u32> {
    let rparen = stat_line.rfind(')')?;
    let after = stat_line.get(rparen + 1..)?.trim_start();
    // Fields after `(comm)`: state (0), ppid (1)
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse::<u32>().ok()
}

fn detect_lxc_container(cgroup_mount: &Path) -> bool {
    if cgroup_mount.join(".lxc").exists() {
        return true;
    }
    fs::read_to_string("/run/systemd/container")
        .is_ok_and(|s| s.lines().any(|l| l.trim().eq_ignore_ascii_case("lxc")))
}

fn lxc_suffix(in_lxc: bool) -> &'static str {
    if in_lxc {
        " (unprivileged LXC container with restricted /sys/fs/cgroup delegation)"
    } else {
        ""
    }
}

fn parse_u64_label_or_env(
    labels: &HashMap<String, String>,
    label_key: &str,
    env_key: &str,
) -> Option<u64> {
    if let Some(raw) = labels.get(label_key)
        && let Ok(val) = raw.trim().parse::<u64>()
        && val > 0
    {
        return Some(val);
    }
    env::var(env_key)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&val| val > 0)
}

fn read_controller_list(path: &Path) -> io::Result<Vec<String>> {
    let raw = fs::read_to_string(path)?;
    let mut set = BTreeSet::new();
    for tok in raw.split_whitespace() {
        if !tok.is_empty() {
            set.insert(tok.to_string());
        }
    }
    Ok(set.into_iter().collect())
}

fn read_procs(path: &Path) -> io::Result<Vec<u32>> {
    let raw = fs::read_to_string(path)?;
    Ok(raw
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect())
}

fn write_cgroup_file(path: &Path, content: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(content.as_bytes())
}

fn sanitize_cgroup_dir_name(sandbox_id: &str) -> String {
    let sanitized: String = sandbox_id
        .replace("..", "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('.');
    if trimmed.is_empty() {
        "pumice-sandbox".to_string()
    } else if trimmed.starts_with("pumice-") {
        trimmed.to_string()
    } else {
        format!("pumice-{trimmed}")
    }
}

fn create_unique_sandbox_cgroup_dir(
    delegation_root: &Path,
    sandbox_id: &str,
    pid: u32,
) -> io::Result<PathBuf> {
    let base = sanitize_cgroup_dir_name(sandbox_id);
    let primary = delegation_root.join(&base);
    match fs::create_dir(&primary) {
        Ok(()) => Ok(primary),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if read_procs(&primary.join("cgroup.procs"))
                .map(|p| p.is_empty())
                .unwrap_or(false)
            {
                return Ok(primary);
            }
            let alt = delegation_root.join(format!("{base}-{pid}"));
            match fs::create_dir(&alt) {
                Ok(()) => Ok(alt),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(alt),
                Err(e) => Err(e),
            }
        }
        Err(err) => Err(err),
    }
}

fn remove_empty_cgroup_dir(dir: &Path) -> io::Result<()> {
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    fn setup_fake_cgroup_tree(
        tmp: &TempDir,
        rel_path: &str,
        controllers: &str,
        subtree_control: &str,
        procs: &str,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let mount = tmp.path().join("sys_fs_cgroup");
        fs::create_dir_all(&mount).unwrap();
        fs::write(mount.join("cgroup.controllers"), controllers).unwrap();

        let proc_cgroup = tmp.path().join("proc_self_cgroup");
        fs::write(&proc_cgroup, format!("0::{rel_path}\n")).unwrap();

        let target = if rel_path.trim_start_matches('/').is_empty() {
            mount.clone()
        } else {
            mount.join(rel_path.trim_start_matches('/'))
        };
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("cgroup.controllers"), controllers).unwrap();
        fs::write(target.join("cgroup.subtree_control"), subtree_control).unwrap();
        fs::write(target.join("cgroup.procs"), procs).unwrap();
        (mount, proc_cgroup, target)
    }

    #[test]
    fn parses_proc_self_cgroup_v2_and_computes_limits_with_vmm_overhead() {
        let parsed = parse_cgroup_v2_self_path(
            "12:pids:/user.slice\n0::/user.slice/user-1000.slice/pumiced.service\n",
        );
        assert_eq!(
            parsed.as_deref(),
            Some("/user.slice/user-1000.slice/pumiced.service")
        );
        assert_eq!(parse_cgroup_v2_self_path("1:cpu:/legacy\n"), None);

        let mut labels = HashMap::new();
        labels.insert(LABEL_IO_RBPS.to_string(), "10485760".to_string());
        labels.insert(LABEL_IO_WIOPS.to_string(), "2500".to_string());
        let limits = SandboxCgroupLimits::from_sandbox_config(
            4,
            512,
            &labels,
            None,
            Some(Path::new("/tmp")),
        );
        assert_eq!(limits.cpu_max_value().as_deref(), Some("400000 100000\n"));
        // 512 MiB + 128 MiB base overhead + 64 MiB (1/8 of 512 MiB) = 704 MiB
        assert_eq!(limits.memory_max_bytes(), Some(704 * 1024 * 1024));
        let io = limits.io.as_ref().unwrap();
        assert_eq!(
            io.format_io_max(8, 0).as_deref(),
            Some("8:0 rbps=10485760 wiops=2500\n")
        );

        let zero_limits =
            SandboxCgroupLimits::from_sandbox_config(0, 0, &HashMap::new(), None, None);
        assert_eq!(zero_limits.cpu_max_value(), None);
        assert_eq!(zero_limits.memory_max_bytes(), None);
    }

    #[test]
    fn applies_cpu_memory_io_limits_enrolls_pid_and_cleans_up_on_drop_and_async() {
        let tmp = TempDir::new().unwrap();
        let (mount, proc_cgroup, target) = setup_fake_cgroup_tree(
            &tmp,
            "/pumice.slice/pumiced.service",
            "cpu io memory pids\n",
            "cpu io memory\n",
            "",
        );

        // Pre-create the expected sandbox dir with fake cgroup control files? No, `apply_for_pid`
        // creates the dir itself, so in a fake non-kernel temp dir `cpu.max` / `memory.max` /
        // `io.max` / `cgroup.procs` are created as regular files only if `OpenOptions::write`
        // (without create) or pre-populated. Wait: `write_cgroup_file` uses `OpenOptions::write(true)`
        // (without `create`), which matches kernel sysfs semantics! So let's verify what happens on
        // a real non-kernel directory vs pre-populated dir.
        let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
        let diag = gov.probe_diagnostics();
        assert_eq!(diag.state, CgroupDelegationState::Writable);
        assert!(diag.cpu_enforced);
        assert!(diag.memory_enforced);
        assert!(diag.io_enforced);

        // Pre-create `pumice-sb-test` with empty control files simulating kernel cgroupfs auto-creation.
        let sb_dir = target.join("pumice-sb-test");
        fs::create_dir(&sb_dir).unwrap();
        for f in ["cpu.max", "memory.max", "io.max", "cgroup.procs"] {
            fs::write(sb_dir.join(f), "").unwrap();
        }

        let limits = SandboxCgroupLimits {
            vcpu_count: 2,
            mem_size_mib: 256,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_overhead_bytes: Some(64 * 1024 * 1024),
            io: Some(CgroupIoLimits {
                device: Some((259, 0)),
                device_path: None,
                rbps: Some(50_000_000),
                wbps: Some(25_000_000),
                riops: None,
                wiops: None,
            }),
        };

        let (guard_opt, report) = gov.apply_for_pid(4242, "sb-test", &limits);
        let mut guard = guard_opt.expect("delegated cgroup should return guard");
        assert_eq!(report.state, CgroupDelegationState::Writable);
        assert!(report.enrolled_pid);
        assert_eq!(report.cpu_max_written.as_deref(), Some("200000 100000"));
        assert_eq!(report.memory_max_written, Some(320 * 1024 * 1024));
        assert_eq!(
            report.io_max_written.as_deref(),
            Some("259:0 rbps=50000000 wbps=25000000")
        );
        assert_eq!(
            fs::read_to_string(sb_dir.join("cpu.max")).unwrap(),
            "200000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(sb_dir.join("memory.max")).unwrap(),
            format!("{}\n", 320 * 1024 * 1024)
        );
        assert_eq!(
            fs::read_to_string(sb_dir.join("io.max")).unwrap(),
            "259:0 rbps=50000000 wbps=25000000\n"
        );
        assert_eq!(
            fs::read_to_string(sb_dir.join("cgroup.procs")).unwrap(),
            "4242\n"
        );

        // Remove simulated virtual files so `rmdir` succeeds just like kernel cgroupfs when empty.
        for f in ["cpu.max", "memory.max", "io.max", "cgroup.procs"] {
            fs::remove_file(sb_dir.join(f)).unwrap();
        }
        guard.cleanup_now().unwrap();
        assert!(!sb_dir.exists());
    }

    #[test]
    fn degrades_gracefully_in_lxc_or_readonly_delegation_without_failing() {
        let tmp = TempDir::new().unwrap();
        let (mount, proc_cgroup, target) = setup_fake_cgroup_tree(
            &tmp,
            "/user.slice/user-1000.slice/session-c5.scope",
            "cpu memory pids\n",
            "",
            "99999\n",
        );
        fs::create_dir(mount.join(".lxc")).unwrap();

        let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);

        // Case 1: sibling process in cgroup.procs blocks subtree_control (simulated non-delegated).
        let diag_busy = gov.probe_diagnostics();
        assert_eq!(
            diag_busy.state,
            CgroupDelegationState::DegradedReadOnlyOrRestricted
        );
        assert!(diag_busy.in_lxc_container);
        assert!(!diag_busy.cpu_enforced);
        assert!(!diag_busy.memory_enforced);
        assert!(
            diag_busy
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("LXC"))
        );

        let limits = SandboxCgroupLimits::from_sandbox_config(2, 512, &HashMap::new(), None, None);
        let (guard, report) = gov.apply_for_pid(1234, "sb-lxc", &limits);
        assert!(guard.is_none());
        assert_eq!(
            report.state,
            CgroupDelegationState::DegradedReadOnlyOrRestricted
        );
        assert!(!report.enrolled_pid);
        assert!(report.degraded_reason.is_some());

        // Case 2: read-only delegation directory (skip if running as uid 0, which bypasses 0o555).
        // SAFETY: `geteuid` is always safe and has no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        if !is_root {
            fs::set_permissions(&target, fs::Permissions::from_mode(0o555)).unwrap();
            let diag_ro = gov.probe_diagnostics();
            assert_eq!(
                diag_ro.state,
                CgroupDelegationState::DegradedReadOnlyOrRestricted
            );
            assert!(diag_ro.in_lxc_container);
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Case 3: host probe never panics or mutates state even on real `/sys/fs/cgroup`.
        let host_diag = probe_cgroup_diagnostics();
        assert!(matches!(
            host_diag.state,
            CgroupDelegationState::Writable
                | CgroupDelegationState::DegradedReadOnlyOrRestricted
                | CgroupDelegationState::Unavailable
        ));
    }

    #[test]
    fn sanitize_cgroup_dir_name_prevents_traversal() {
        assert_eq!(sanitize_cgroup_dir_name("sb-123"), "pumice-sb-123");
        assert_eq!(
            sanitize_cgroup_dir_name("../../etc/passwd"),
            "pumice-______etc_passwd"
        );
        assert_eq!(sanitize_cgroup_dir_name("..."), "pumice-__");
        assert_eq!(sanitize_cgroup_dir_name("."), "pumice-sandbox");
        assert_eq!(sanitize_cgroup_dir_name("pumice-abc"), "pumice-abc");
    }

    #[test]
    fn reports_unavailable_without_cgroup_v2_and_writable_when_only_self_in_procs() {
        let tmp = TempDir::new().unwrap();
        let missing_mount = tmp.path().join("missing_cgroup");
        let missing_proc = tmp.path().join("missing_proc");
        let gov_unavail = CgroupGovernor::with_paths(&missing_mount, &missing_proc, None);
        assert_eq!(
            gov_unavail.probe_diagnostics().state,
            CgroupDelegationState::Unavailable
        );

        let self_pid = format!("{}\n", std::process::id());
        let (mount, proc_cgroup, _target) = setup_fake_cgroup_tree(
            &tmp,
            "/user.slice/pumiced.service",
            "cpu memory\n",
            "",
            &self_pid,
        );
        let gov_self = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
        let diag = gov_self.probe_diagnostics();
        assert_eq!(diag.state, CgroupDelegationState::Writable);
        assert!(diag.cpu_enforced);
        assert!(diag.memory_enforced);
    }

    #[test]
    fn resolves_parent_delegation_root_from_daemon_leaf_and_root_cgroup_and_sysfs_partition() {
        let tmp = TempDir::new().unwrap();
        let (mount, proc_cgroup, target) = setup_fake_cgroup_tree(
            &tmp,
            "/user.slice/pumiced.service/pumice-daemon",
            "cpu memory\n",
            "",
            "12345\n",
        );
        let parent = target.parent().unwrap();
        fs::write(parent.join("cgroup.controllers"), "cpu memory\n").unwrap();
        fs::write(parent.join("cgroup.subtree_control"), "cpu memory\n").unwrap();
        fs::write(parent.join("cgroup.procs"), "").unwrap();

        let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
        let diag = gov.probe_diagnostics();
        assert_eq!(diag.state, CgroupDelegationState::Writable);
        assert_eq!(diag.delegation_root.as_deref(), Some(parent));

        // Root cgroup (`0::/`) allows `cgroup.subtree_control` even with non-empty `cgroup.procs`.
        let root_tmp = TempDir::new().unwrap();
        let (root_mount, root_proc, _) =
            setup_fake_cgroup_tree(&root_tmp, "/", "cpu memory\n", "", "1\n99999\n");
        let root_gov = CgroupGovernor::with_paths(&root_mount, &root_proc, None);
        let root_diag = root_gov.probe_diagnostics();
        assert_eq!(root_diag.state, CgroupDelegationState::Writable);

        // Partition `(259, 1)` resolves to parent whole block device `(259, 0)` via sysfs.
        let sys_block = tmp.path().join("sys_dev_block");
        let parent_dir = sys_block.join("259:0");
        let part_dir = parent_dir.join("nvme0n1p1");
        fs::create_dir_all(&part_dir).unwrap();
        fs::write(parent_dir.join("dev"), "259:0\n").unwrap();
        fs::write(part_dir.join("partition"), "1\n").unwrap();
        std::os::unix::fs::symlink(&part_dir, sys_block.join("259:1")).unwrap();
        assert_eq!(
            resolve_whole_block_device_with_sysfs(259, 1, &sys_block),
            (259, 0)
        );
        assert_eq!(
            resolve_whole_block_device_with_sysfs(0, 42, &sys_block),
            (0, 42)
        );

        // Proc stat PPid parsing handles spaces and parentheses inside `(comm)`.
        assert_eq!(
            parse_proc_stat_ppid("42 (firecracker ) vmm) S 17 42 42 0 -1"),
            Some(17)
        );
    }
}

//! Read-only Prometheus text exposition metrics and localhost HTTP endpoint for `pumiced`.
//!
//! Opt-in via `--metrics-addr <LOOPBACK_ADDR>` (`PUMICE_METRICS_ADDR`). When disabled (the
//! default), no TCP socket is bound and daemon startup/tests remain completely unchanged.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use pumice_proxy::MetricsSnapshot;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use crate::sandbox::SandboxManager;
use crate::sandbox_state::SandboxPhase;

/// Prometheus text exposition format `Content-Type` header value (`0.0.4`).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Latency histogram bucket upper bounds in seconds (50 us to 10 s).
pub const LATENCY_BUCKETS_SECS: &[f64] = &[
    0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
    1.0, 2.5, 5.0, 10.0,
];

const MAX_HTTP_REQUEST_BYTES: usize = 8 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_SCRAPES: usize = 64;

static GLOBAL_METRICS: OnceLock<DaemonMetrics> = OnceLock::new();

/// Classification of proxy egress blocks for Prometheus counter breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyBlockReason {
    Policy,
    Ssrf,
    SecretLeak,
    Other,
}

#[derive(Debug)]
struct LatencyHistogram {
    // Non-cumulative per-bucket counters plus an overflow counter (> last bound).
    // Cumulative counts are computed during `snapshot()` so concurrent scrapes never observe
    // non-monotonic buckets (`bucket[i] > bucket[i+1]`).
    buckets: Vec<(f64, AtomicU64)>,
    overflow: AtomicU64,
    sum_nanos: AtomicU64,
}

impl LatencyHistogram {
    fn new(bounds: &[f64]) -> Self {
        let buckets = bounds
            .iter()
            .copied()
            .map(|le| (le, AtomicU64::new(0)))
            .collect();
        Self {
            buckets,
            overflow: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    fn observe(&self, duration: Duration) {
        let secs = duration.as_secs_f64();
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        let idx = self.buckets.partition_point(|(le, _)| *le < secs);
        if let Some((_, bucket)) = self.buckets.get(idx) {
            bucket.fetch_add(1, Ordering::Relaxed);
        } else {
            self.overflow.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn observe_micros(&self, micros: u64) {
        self.observe(Duration::from_micros(micros));
    }

    fn snapshot(&self) -> HistogramSnapshot {
        let mut cumulative = 0u64;
        let mut buckets = Vec::with_capacity(self.buckets.len());
        for (le, cnt) in &self.buckets {
            cumulative = cumulative.saturating_add(cnt.load(Ordering::Relaxed));
            buckets.push((*le, cumulative));
        }
        let count = cumulative.saturating_add(self.overflow.load(Ordering::Relaxed));
        let sum_nanos = self.sum_nanos.load(Ordering::Relaxed);
        HistogramSnapshot {
            buckets,
            count,
            sum_secs: (sum_nanos as f64) / 1_000_000_000.0,
        }
    }
}

#[derive(Debug, Clone)]
struct HistogramSnapshot {
    buckets: Vec<(f64, u64)>,
    count: u64,
    sum_secs: f64,
}

#[derive(Debug)]
struct DaemonMetricsInner {
    started_at: Instant,
    spare_pool_hits: AtomicU64,
    spare_pool_misses: AtomicU64,
    standby_pool_hits: AtomicU64,
    standby_pool_misses: AtomicU64,
    fork_latency: LatencyHistogram,
    rollback_latency: LatencyHistogram,
    proxy_blocks_policy: AtomicU64,
    proxy_blocks_ssrf: AtomicU64,
    proxy_blocks_secret_leak: AtomicU64,
    proxy_blocks_other: AtomicU64,
    proxy_scrubs: AtomicU64,
    disk_leases_acquired: AtomicU64,
    disk_leases_released: AtomicU64,
    disk_leases_active_fallback: AtomicU64,
    active_sandboxes_fallback: AtomicU64,
}

impl DaemonMetricsInner {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            spare_pool_hits: AtomicU64::new(0),
            spare_pool_misses: AtomicU64::new(0),
            standby_pool_hits: AtomicU64::new(0),
            standby_pool_misses: AtomicU64::new(0),
            fork_latency: LatencyHistogram::new(LATENCY_BUCKETS_SECS),
            rollback_latency: LatencyHistogram::new(LATENCY_BUCKETS_SECS),
            proxy_blocks_policy: AtomicU64::new(0),
            proxy_blocks_ssrf: AtomicU64::new(0),
            proxy_blocks_secret_leak: AtomicU64::new(0),
            proxy_blocks_other: AtomicU64::new(0),
            proxy_scrubs: AtomicU64::new(0),
            disk_leases_acquired: AtomicU64::new(0),
            disk_leases_released: AtomicU64::new(0),
            disk_leases_active_fallback: AtomicU64::new(0),
            active_sandboxes_fallback: AtomicU64::new(0),
        }
    }
}

/// Lock-free Prometheus metrics registry for `pumiced`.
///
/// Cloning is cheap (shares the underlying atomic counters via [`Arc`]). Daemon subsystems can
/// either hold a clone or call [`DaemonMetrics::global()`] to record observations.
#[derive(Debug, Clone)]
pub struct DaemonMetrics {
    inner: Arc<DaemonMetricsInner>,
}

impl Default for DaemonMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonMetrics {
    /// Create an isolated metrics registry (useful in unit/integration tests).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(DaemonMetricsInner::new()),
        }
    }

    /// Return the process-wide shared [`DaemonMetrics`] registry.
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_METRICS.get_or_init(Self::new)
    }

    /// Record an idle spare-VMM pool hit.
    pub fn record_spare_pool_hit(&self) {
        self.inner.spare_pool_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an idle spare-VMM pool miss (cold spawn fallback).
    pub fn record_spare_pool_miss(&self) {
        self.inner.spare_pool_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a checkpoint-preloaded standby-VMM pool hit.
    pub fn record_standby_pool_hit(&self) {
        self.inner.standby_pool_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a checkpoint-preloaded standby-VMM pool miss.
    pub fn record_standby_pool_miss(&self) {
        self.inner
            .standby_pool_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Observe a sandbox fork duration.
    pub fn observe_fork_duration(&self, duration: Duration) {
        self.inner.fork_latency.observe(duration);
    }

    /// Observe a sandbox fork duration in microseconds.
    pub fn observe_fork_micros(&self, micros: u64) {
        self.inner.fork_latency.observe_micros(micros);
    }

    /// Observe an in-place rollback duration.
    pub fn observe_rollback_duration(&self, duration: Duration) {
        self.inner.rollback_latency.observe(duration);
    }

    /// Observe an in-place rollback duration in microseconds.
    pub fn observe_rollback_micros(&self, micros: u64) {
        self.inner.rollback_latency.observe_micros(micros);
    }

    /// Record a single proxy-blocked request without a specific reason breakdown.
    pub fn record_proxy_block(&self) {
        self.record_proxy_block_reason(ProxyBlockReason::Other);
    }

    /// Record a single proxy-blocked request classified by [`ProxyBlockReason`].
    pub fn record_proxy_block_reason(&self, reason: ProxyBlockReason) {
        self.add_proxy_blocks_reason(reason, 1);
    }

    /// Add `count` proxy-blocked requests classified by [`ProxyBlockReason`].
    pub fn add_proxy_blocks_reason(&self, reason: ProxyBlockReason, count: u64) {
        let target = match reason {
            ProxyBlockReason::Policy => &self.inner.proxy_blocks_policy,
            ProxyBlockReason::Ssrf => &self.inner.proxy_blocks_ssrf,
            ProxyBlockReason::SecretLeak => &self.inner.proxy_blocks_secret_leak,
            ProxyBlockReason::Other => &self.inner.proxy_blocks_other,
        };
        target.fetch_add(count, Ordering::Relaxed);
    }

    /// Record a single upstream response secret scrub event.
    pub fn record_proxy_scrub(&self) {
        self.add_proxy_scrubs(1);
    }

    /// Add `count` upstream response secret scrub events.
    pub fn add_proxy_scrubs(&self, count: u64) {
        self.inner.proxy_scrubs.fetch_add(count, Ordering::Relaxed);
    }

    /// Record the delta between two [`pumice_proxy::MetricsSnapshot`] samples without double
    /// counting.
    pub fn observe_proxy_snapshot_delta(&self, prev: &MetricsSnapshot, curr: &MetricsSnapshot) {
        let policy = curr.denied_policy.saturating_sub(prev.denied_policy);
        let ssrf = curr.denied_ssrf.saturating_sub(prev.denied_ssrf);
        let secret_leak = curr
            .denied_secret_leak
            .saturating_sub(prev.denied_secret_leak);
        let scrubbed = curr
            .responses_scrubbed
            .saturating_sub(prev.responses_scrubbed);

        if policy > 0 {
            self.add_proxy_blocks_reason(ProxyBlockReason::Policy, policy);
        }
        if ssrf > 0 {
            self.add_proxy_blocks_reason(ProxyBlockReason::Ssrf, ssrf);
        }
        if secret_leak > 0 {
            self.add_proxy_blocks_reason(ProxyBlockReason::SecretLeak, secret_leak);
        }
        if scrubbed > 0 {
            self.add_proxy_scrubs(scrubbed);
        }
    }

    /// Record a persistent disk attachment lease acquisition.
    pub fn record_disk_lease_acquire(&self) {
        self.inner
            .disk_leases_acquired
            .fetch_add(1, Ordering::Relaxed);
        self.inner
            .disk_leases_active_fallback
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a persistent disk attachment lease release (saturating at zero).
    pub fn record_disk_lease_release(&self) {
        self.inner
            .disk_leases_released
            .fetch_add(1, Ordering::Relaxed);
        let mut cur = self
            .inner
            .disk_leases_active_fallback
            .load(Ordering::Relaxed);
        while cur > 0 {
            match self
                .inner
                .disk_leases_active_fallback
                .compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    /// Update the fallback active sandbox gauge when rendering without a live [`SandboxManager`].
    pub fn set_active_sandboxes(&self, count: u64) {
        self.inner
            .active_sandboxes_fallback
            .store(count, Ordering::Relaxed);
    }

    /// Render Prometheus text exposition (`0.0.4`), sampling live gauges from `manager` when
    /// provided.
    pub async fn render_prometheus(&self, manager: Option<&SandboxManager>) -> String {
        let live = match manager {
            Some(mgr) => {
                mgr.proxies().sync_metrics(self);
                LiveDaemonSnapshot::collect(mgr).await
            }
            None => LiveDaemonSnapshot::from_fallback(self),
        };
        self.format_prometheus(&live)
    }

    /// Render Prometheus text exposition (`0.0.4`) synchronously using recorded counters/gauges.
    #[must_use]
    pub fn render_prometheus_sync(&self) -> String {
        let live = LiveDaemonSnapshot::from_fallback(self);
        self.format_prometheus(&live)
    }

    fn format_prometheus(&self, live: &LiveDaemonSnapshot) -> String {
        let mut out = String::with_capacity(4096);

        // Active sandboxes + state breakdown
        write_metric_header(
            &mut out,
            "pumice_sandboxes_active",
            "gauge",
            "Current number of non-terminal sandboxes managed by pumiced.",
        );
        let _ = writeln!(out, "pumice_sandboxes_active {}", live.sandboxes_active);

        write_metric_header(
            &mut out,
            "pumice_sandboxes_by_state",
            "gauge",
            "Current number of sandboxes partitioned by lifecycle state.",
        );
        for (state, count) in &live.sandboxes_by_state {
            let _ = writeln!(
                out,
                "pumice_sandboxes_by_state{{state=\"{state}\"}} {count}"
            );
        }

        write_metric_header(
            &mut out,
            "pumice_checkpoints_total",
            "gauge",
            "Current number of checkpoints stored in the daemon checkpoint store.",
        );
        let _ = writeln!(out, "pumice_checkpoints_total {}", live.checkpoints_total);

        write_metric_header(
            &mut out,
            "pumice_pty_sessions_active",
            "gauge",
            "Current number of tracked interactive PTY sessions across live sandboxes.",
        );
        let _ = writeln!(
            out,
            "pumice_pty_sessions_active {}",
            live.pty_sessions_active
        );

        // Spare-pool gauges & hit/miss counters
        write_metric_header(
            &mut out,
            "pumice_spare_pool_warm",
            "gauge",
            "Current number of pre-spawned idle VMM processes in the spare pool.",
        );
        let _ = writeln!(out, "pumice_spare_pool_warm {}", live.spare_pool_warm);

        write_metric_header(
            &mut out,
            "pumice_spare_pool_target",
            "gauge",
            "Configured target size for the spare VMM pool.",
        );
        let _ = writeln!(out, "pumice_spare_pool_target {}", live.spare_pool_target);

        write_metric_header(
            &mut out,
            "pumice_spare_pool_hits_total",
            "counter",
            "Total number of spare VMM pool acquisitions satisfied by a pre-warmed idle VMM.",
        );
        let _ = writeln!(
            out,
            "pumice_spare_pool_hits_total {}",
            self.inner.spare_pool_hits.load(Ordering::Relaxed)
        );

        write_metric_header(
            &mut out,
            "pumice_spare_pool_misses_total",
            "counter",
            "Total number of spare VMM pool acquisitions that fell back to a cold VMM spawn.",
        );
        let _ = writeln!(
            out,
            "pumice_spare_pool_misses_total {}",
            self.inner.spare_pool_misses.load(Ordering::Relaxed)
        );

        write_metric_header(
            &mut out,
            "pumice_standby_pool_hits_total",
            "counter",
            "Total number of forks satisfied by a checkpoint-preloaded standby VMM.",
        );
        let _ = writeln!(
            out,
            "pumice_standby_pool_hits_total {}",
            self.inner.standby_pool_hits.load(Ordering::Relaxed)
        );

        write_metric_header(
            &mut out,
            "pumice_standby_pool_misses_total",
            "counter",
            "Total number of forks that missed the checkpoint standby VMM cache.",
        );
        let _ = writeln!(
            out,
            "pumice_standby_pool_misses_total {}",
            self.inner.standby_pool_misses.load(Ordering::Relaxed)
        );

        // Fork & rollback latency histograms
        let fork_hist = self.inner.fork_latency.snapshot();
        write_histogram(
            &mut out,
            "pumice_fork_duration_seconds",
            "Sandbox fork latency distribution in seconds.",
            &fork_hist,
        );

        let rollback_hist = self.inner.rollback_latency.snapshot();
        write_histogram(
            &mut out,
            "pumice_rollback_duration_seconds",
            "Sandbox in-place rollback latency distribution in seconds.",
            &rollback_hist,
        );

        // Proxy block & scrub counters
        let policy_blocks = self.inner.proxy_blocks_policy.load(Ordering::Relaxed);
        let ssrf_blocks = self.inner.proxy_blocks_ssrf.load(Ordering::Relaxed);
        let secret_blocks = self.inner.proxy_blocks_secret_leak.load(Ordering::Relaxed);
        let other_blocks = self.inner.proxy_blocks_other.load(Ordering::Relaxed);
        let total_blocks = policy_blocks
            .saturating_add(ssrf_blocks)
            .saturating_add(secret_blocks)
            .saturating_add(other_blocks);

        write_metric_header(
            &mut out,
            "pumice_proxy_listeners_active",
            "gauge",
            "Current number of active per-sandbox egress proxy listeners.",
        );
        let _ = writeln!(
            out,
            "pumice_proxy_listeners_active {}",
            live.proxy_listeners_active
        );

        write_metric_header(
            &mut out,
            "pumice_proxy_blocks_total",
            "counter",
            "Total number of sandbox egress requests blocked by pumice-proxy.",
        );
        let _ = writeln!(out, "pumice_proxy_blocks_total {total_blocks}");

        write_metric_header(
            &mut out,
            "pumice_proxy_blocks_by_reason_total",
            "counter",
            "Total number of proxy-blocked requests partitioned by denial reason.",
        );
        let _ = writeln!(
            out,
            "pumice_proxy_blocks_by_reason_total{{reason=\"policy\"}} {policy_blocks}"
        );
        let _ = writeln!(
            out,
            "pumice_proxy_blocks_by_reason_total{{reason=\"ssrf\"}} {ssrf_blocks}"
        );
        let _ = writeln!(
            out,
            "pumice_proxy_blocks_by_reason_total{{reason=\"secret_leak\"}} {secret_blocks}"
        );
        let _ = writeln!(
            out,
            "pumice_proxy_blocks_by_reason_total{{reason=\"other\"}} {other_blocks}"
        );

        write_metric_header(
            &mut out,
            "pumice_proxy_scrubs_total",
            "counter",
            "Total number of upstream proxy responses scrubbed for secret placeholders.",
        );
        let _ = writeln!(
            out,
            "pumice_proxy_scrubs_total {}",
            self.inner.proxy_scrubs.load(Ordering::Relaxed)
        );

        // Persistent disk leases
        write_metric_header(
            &mut out,
            "pumice_disk_leases_active",
            "gauge",
            "Current number of active persistent disk attachment leases.",
        );
        let _ = writeln!(out, "pumice_disk_leases_active {}", live.disk_leases_active);

        write_metric_header(
            &mut out,
            "pumice_disk_leases_by_mode",
            "gauge",
            "Current active persistent disk leases partitioned by attachment mode.",
        );
        let _ = writeln!(
            out,
            "pumice_disk_leases_by_mode{{mode=\"read_write\"}} {}",
            live.disk_leases_rw
        );
        let _ = writeln!(
            out,
            "pumice_disk_leases_by_mode{{mode=\"read_only\"}} {}",
            live.disk_leases_ro
        );

        write_metric_header(
            &mut out,
            "pumice_disk_leases_acquired_total",
            "counter",
            "Total number of persistent disk attachment leases acquired.",
        );
        let _ = writeln!(
            out,
            "pumice_disk_leases_acquired_total {}",
            self.inner.disk_leases_acquired.load(Ordering::Relaxed)
        );

        write_metric_header(
            &mut out,
            "pumice_disk_leases_released_total",
            "counter",
            "Total number of persistent disk attachment leases released.",
        );
        let _ = writeln!(
            out,
            "pumice_disk_leases_released_total {}",
            self.inner.disk_leases_released.load(Ordering::Relaxed)
        );

        // Daemon process resource gauges
        write_metric_header(
            &mut out,
            "pumice_daemon_uptime_seconds",
            "gauge",
            "Daemon uptime in seconds since metrics registry initialization.",
        );
        let _ = writeln!(
            out,
            "pumice_daemon_uptime_seconds {:.6}",
            self.inner.started_at.elapsed().as_secs_f64()
        );

        if let Some(open_fds) = read_self_open_fds() {
            write_metric_header(
                &mut out,
                "pumice_daemon_open_fds",
                "gauge",
                "Current number of open file descriptors in the pumiced process.",
            );
            let _ = writeln!(out, "pumice_daemon_open_fds {open_fds}");
        }

        if let Some(rss_bytes) = read_self_rss_bytes() {
            write_metric_header(
                &mut out,
                "pumice_daemon_resident_memory_bytes",
                "gauge",
                "Current resident set size (RSS) of the pumiced process in bytes.",
            );
            let _ = writeln!(out, "pumice_daemon_resident_memory_bytes {rss_bytes}");
        }

        out
    }
}

#[derive(Debug)]
struct LiveDaemonSnapshot {
    sandboxes_active: u64,
    sandboxes_by_state: [(&'static str, u64); 8],
    checkpoints_total: u64,
    pty_sessions_active: u64,
    spare_pool_warm: u64,
    spare_pool_target: u64,
    proxy_listeners_active: u64,
    disk_leases_active: u64,
    disk_leases_rw: u64,
    disk_leases_ro: u64,
}

impl LiveDaemonSnapshot {
    fn from_fallback(metrics: &DaemonMetrics) -> Self {
        let active = metrics
            .inner
            .active_sandboxes_fallback
            .load(Ordering::Relaxed);
        let disk_active = metrics
            .inner
            .disk_leases_active_fallback
            .load(Ordering::Relaxed);
        Self {
            sandboxes_active: active,
            sandboxes_by_state: [
                ("starting", 0),
                ("ready", active),
                ("running", 0),
                ("checkpointing", 0),
                ("rolling_back", 0),
                ("stopping", 0),
                ("stopped", 0),
                ("failed", 0),
            ],
            checkpoints_total: 0,
            pty_sessions_active: 0,
            spare_pool_warm: 0,
            spare_pool_target: 0,
            proxy_listeners_active: 0,
            disk_leases_active: disk_active,
            disk_leases_rw: 0,
            disk_leases_ro: 0,
        }
    }

    async fn collect(manager: &SandboxManager) -> Self {
        let mut starting = 0u64;
        let mut ready = 0u64;
        let mut running = 0u64;
        let mut checkpointing = 0u64;
        let mut rolling_back = 0u64;
        let mut stopping = 0u64;
        let mut stopped = 0u64;
        let mut failed = 0u64;
        let mut pty_sessions_active = 0u64;
        let mut disk_leases_active = 0u64;
        let mut disk_leases_rw = 0u64;
        let mut disk_leases_ro = 0u64;

        if let Ok(guard) = manager.sandboxes.read() {
            for sb in guard.values() {
                match sb.phase {
                    SandboxPhase::Starting => starting += 1,
                    SandboxPhase::Ready => ready += 1,
                    SandboxPhase::Running => running += 1,
                    SandboxPhase::Checkpointing => checkpointing += 1,
                    SandboxPhase::RollingBack => rolling_back += 1,
                    SandboxPhase::Stopping => stopping += 1,
                    SandboxPhase::Stopped => stopped += 1,
                    SandboxPhase::Failed => failed += 1,
                }
                pty_sessions_active = pty_sessions_active
                    .saturating_add(u64::try_from(sb.pty_sessions.len()).unwrap_or(u64::MAX));
                if sb.disk_lease.is_some() {
                    disk_leases_active += 1;
                    if sb.disk_info.as_ref().is_some_and(|d| d.read_only) {
                        disk_leases_ro += 1;
                    } else {
                        disk_leases_rw += 1;
                    }
                }
            }
        }

        let sandboxes_active = starting
            .saturating_add(ready)
            .saturating_add(running)
            .saturating_add(checkpointing)
            .saturating_add(rolling_back);
        let checkpoints_total =
            u64::try_from(manager.checkpoints().list(&HashMap::new()).len()).unwrap_or(u64::MAX);
        let spare_pool_warm =
            u64::try_from(manager.spare_pool().warm_count().await).unwrap_or(u64::MAX);
        let spare_pool_target =
            u64::try_from(manager.spare_pool().target_size()).unwrap_or(u64::MAX);
        let proxy_listeners_active =
            u64::try_from(manager.proxies().active_count()).unwrap_or(u64::MAX);

        Self {
            sandboxes_active,
            sandboxes_by_state: [
                ("starting", starting),
                ("ready", ready),
                ("running", running),
                ("checkpointing", checkpointing),
                ("rolling_back", rolling_back),
                ("stopping", stopping),
                ("stopped", stopped),
                ("failed", failed),
            ],
            checkpoints_total,
            pty_sessions_active,
            spare_pool_warm,
            spare_pool_target,
            proxy_listeners_active,
            disk_leases_active,
            disk_leases_rw,
            disk_leases_ro,
        }
    }
}

fn write_metric_header(out: &mut String, name: &str, metric_type: &str, help: &str) {
    let escaped_help = help.replace('\\', "\\\\").replace('\n', "\\n");
    let _ = writeln!(out, "# HELP {name} {escaped_help}");
    let _ = writeln!(out, "# TYPE {name} {metric_type}");
}

fn write_histogram(out: &mut String, name: &str, help: &str, snap: &HistogramSnapshot) {
    write_metric_header(out, name, "histogram", help);
    for (le, count) in &snap.buckets {
        let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {count}");
    }
    let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", snap.count);
    let _ = writeln!(out, "{name}_sum {:.9}", snap.sum_secs);
    let _ = writeln!(out, "{name}_count {}", snap.count);
}

fn read_self_open_fds() -> Option<u64> {
    let entries = fs::read_dir("/proc/self/fd").ok()?;
    let count = entries.filter_map(Result::ok).count();
    u64::try_from(count).ok()
}

fn read_self_rss_bytes() -> Option<u64> {
    let raw = fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = raw.split_whitespace().nth(1)?.parse().ok()?;
    #[cfg(unix)]
    let page_size = {
        // SAFETY: standard POSIX sysconf query for OS page size.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(sz).ok().filter(|&v| v > 0).unwrap_or(4096)
    };
    #[cfg(not(unix))]
    let page_size = 4096u64;
    resident_pages.checked_mul(page_size)
}

/// Validate that a metrics bind address is loopback-bound (`127.0.0.1` or `::1`).
///
/// # Errors
/// Returns an error if `addr` is not a loopback IP address.
pub fn validate_metrics_addr(addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!(
            "--metrics-addr must be loopback-bound (127.0.0.1 or ::1) for read-only local \
             exposure, got {addr}"
        );
    }
    Ok(())
}

/// Read-only localhost HTTP server exposing Prometheus `/metrics` text format.
#[derive(Debug)]
pub struct MetricsServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    manager: Option<Arc<SandboxManager>>,
    metrics: DaemonMetrics,
}

impl MetricsServer {
    /// Bind a read-only Prometheus metrics HTTP listener on `addr` (must be loopback).
    ///
    /// # Errors
    /// Returns an error if `addr` is non-loopback or binding fails.
    pub async fn bind(
        addr: SocketAddr,
        manager: Option<Arc<SandboxManager>>,
        metrics: DaemonMetrics,
    ) -> Result<Self> {
        validate_metrics_addr(addr)?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind metrics HTTP listener on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("failed to query bound metrics listener address")?;
        Ok(Self {
            listener,
            local_addr,
            manager,
            metrics,
        })
    }

    /// Return the actual bound socket address (useful when binding `:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serve read-only HTTP `/metrics` and `/healthz` requests until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        let MetricsServer {
            listener,
            local_addr,
            manager,
            metrics,
        } = self;

        info!(addr = %local_addr, "pumiced metrics HTTP listener serving read-only /metrics");
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                () = &mut shutdown => {
                    info!(addr = %local_addr, "pumiced metrics HTTP listener shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                                debug!("metrics HTTP concurrency limit reached; dropping connection");
                                drop(stream);
                                continue;
                            };
                            let mgr = manager.clone();
                            let reg = metrics.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(err) = handle_http_connection(stream, mgr.as_deref(), &reg).await {
                                    debug!(error = %err, "metrics HTTP connection closed with error");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "metrics HTTP accept failed");
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    manager: Option<&SandboxManager>,
    metrics: &DaemonMetrics,
) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let read_result = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_HTTP_REQUEST_BYTES {
                bail!("HTTP request header exceeds {MAX_HTTP_REQUEST_BYTES} bytes");
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;

    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"bad request\n",
                false,
                None,
            )
            .await?;
            return Err(err);
        }
        Err(_) => {
            write_http_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain; charset=utf-8",
                b"request timeout\n",
                false,
                None,
            )
            .await?;
            return Ok(());
        }
    }

    let raw_req = String::from_utf8_lossy(&buf);
    let Some(request_line) = raw_req.lines().next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"malformed request line\n",
            false,
            None,
        )
        .await?;
        return Ok(());
    };
    if !version.starts_with("HTTP/1.") {
        write_http_response(
            &mut stream,
            "505 HTTP Version Not Supported",
            "text/plain; charset=utf-8",
            b"unsupported HTTP version\n",
            false,
            None,
        )
        .await?;
        return Ok(());
    }

    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"method not allowed; read-only endpoint supports GET and HEAD\n",
                false,
                Some("Allow: GET, HEAD\r\n"),
            )
            .await?;
            return Ok(());
        }
    };

    let path = raw_target.split('?').next().unwrap_or(raw_target);
    match path {
        "/metrics" => {
            let body = metrics.render_prometheus(manager).await;
            write_http_response(
                &mut stream,
                "200 OK",
                PROMETHEUS_CONTENT_TYPE,
                body.as_bytes(),
                head_only,
                None,
            )
            .await?;
        }
        "/healthz" => {
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                b"ok\n",
                head_only,
                None,
            )
            .await?;
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                head_only,
                None,
            )
            .await?;
        }
    }

    Ok(())
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_headers: Option<&str>,
) -> Result<()> {
    let extra = extra_headers.unwrap_or("");
    let headers = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         {extra}\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    if !head_only && !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_exposition_renders_all_required_families_and_histograms() {
        let metrics = DaemonMetrics::new();
        metrics.set_active_sandboxes(3);
        metrics.record_spare_pool_hit();
        metrics.record_spare_pool_hit();
        metrics.record_spare_pool_miss();
        metrics.record_standby_pool_hit();
        metrics.record_standby_pool_miss();
        metrics.observe_fork_micros(420);
        metrics.observe_fork_duration(Duration::from_millis(12));
        metrics.observe_rollback_micros(250);
        metrics.observe_rollback_duration(Duration::from_secs(12));
        metrics.record_proxy_block();
        metrics.record_proxy_block_reason(ProxyBlockReason::Policy);
        metrics.record_proxy_block_reason(ProxyBlockReason::Ssrf);
        metrics.record_proxy_block_reason(ProxyBlockReason::SecretLeak);
        metrics.add_proxy_scrubs(4);
        metrics.record_disk_lease_acquire();
        metrics.record_disk_lease_acquire();
        metrics.record_disk_lease_release();

        let text = metrics.render_prometheus_sync();

        assert!(text.contains("# TYPE pumice_sandboxes_active gauge"));
        assert!(text.contains("pumice_sandboxes_active 3\n"));
        assert!(text.contains("pumice_spare_pool_hits_total 2\n"));
        assert!(text.contains("pumice_spare_pool_misses_total 1\n"));
        assert!(text.contains("pumice_standby_pool_hits_total 1\n"));
        assert!(text.contains("pumice_standby_pool_misses_total 1\n"));

        assert!(text.contains("# TYPE pumice_fork_duration_seconds histogram"));
        assert!(text.contains("pumice_fork_duration_seconds_bucket{le=\"0.0005\"} 1\n"));
        assert!(text.contains("pumice_fork_duration_seconds_bucket{le=\"0.025\"} 2\n"));
        assert!(text.contains("pumice_fork_duration_seconds_bucket{le=\"+Inf\"} 2\n"));
        assert!(text.contains("pumice_fork_duration_seconds_count 2\n"));

        assert!(text.contains("# TYPE pumice_rollback_duration_seconds histogram"));
        assert!(text.contains("pumice_rollback_duration_seconds_bucket{le=\"0.00025\"} 1\n"));
        // 12s exceeds the 10.0s bucket, so 10.0 has 1 and +Inf has 2.
        assert!(text.contains("pumice_rollback_duration_seconds_bucket{le=\"10\"} 1\n"));
        assert!(text.contains("pumice_rollback_duration_seconds_bucket{le=\"+Inf\"} 2\n"));
        assert!(text.contains("pumice_rollback_duration_seconds_count 2\n"));

        assert!(text.contains("pumice_proxy_blocks_total 4\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"policy\"} 1\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"ssrf\"} 1\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"secret_leak\"} 1\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"other\"} 1\n"));
        assert!(text.contains("pumice_proxy_scrubs_total 4\n"));

        assert!(text.contains("pumice_disk_leases_active 1\n"));
        assert!(text.contains("pumice_disk_leases_acquired_total 2\n"));
        assert!(text.contains("pumice_disk_leases_released_total 1\n"));
    }

    #[test]
    fn disk_lease_release_saturates_at_zero_and_proxy_delta_avoids_double_counting() {
        let metrics = DaemonMetrics::new();
        metrics.record_disk_lease_release();
        let text = metrics.render_prometheus_sync();
        assert!(text.contains("pumice_disk_leases_active 0\n"));
        assert!(text.contains("pumice_disk_leases_released_total 1\n"));

        let s1 = MetricsSnapshot {
            denied_policy: 2,
            denied_ssrf: 1,
            denied_secret_leak: 3,
            responses_scrubbed: 5,
            ..Default::default()
        };
        let s2 = MetricsSnapshot {
            denied_policy: 5,
            denied_ssrf: 1,
            denied_secret_leak: 4,
            responses_scrubbed: 9,
            ..Default::default()
        };
        metrics.observe_proxy_snapshot_delta(&MetricsSnapshot::default(), &s1);
        metrics.observe_proxy_snapshot_delta(&s1, &s2);
        let text = metrics.render_prometheus_sync();
        assert!(text.contains("pumice_proxy_blocks_total 10\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"policy\"} 5\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"ssrf\"} 1\n"));
        assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"secret_leak\"} 4\n"));
        assert!(text.contains("pumice_proxy_scrubs_total 9\n"));
    }

    #[test]
    fn validate_metrics_addr_rejects_non_loopback_and_accepts_loopback() {
        validate_metrics_addr("127.0.0.1:9090".parse().unwrap()).unwrap();
        validate_metrics_addr("[::1]:0".parse().unwrap()).unwrap();
        let err = validate_metrics_addr("0.0.0.0:9090".parse().unwrap()).unwrap_err();
        assert!(err.to_string().contains("loopback-bound"), "{err}");
    }

    #[test]
    fn latency_histogram_snapshot_is_always_monotonic_under_concurrency() {
        const WRITERS: usize = 4;
        const PER_WRITER: usize = 25_000;

        let hist = Arc::new(LatencyHistogram::new(LATENCY_BUCKETS_SECS));
        let done_writers = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let mut writers = Vec::new();
        for t in 0..WRITERS {
            let h = Arc::clone(&hist);
            let done = Arc::clone(&done_writers);
            writers.push(std::thread::spawn(move || {
                for i in 0..PER_WRITER {
                    let micros = match (i + t) % 5 {
                        0 => 20,
                        1 => 400,
                        2 => 15_000,
                        3 => 800_000,
                        _ => 15_000_000,
                    };
                    h.observe_micros(micros);
                }
                done.fetch_add(1, std::sync::atomic::Ordering::Release);
            }));
        }

        while done_writers.load(std::sync::atomic::Ordering::Acquire) < WRITERS {
            let snap = hist.snapshot();
            let mut prev = 0u64;
            for (_, count) in &snap.buckets {
                assert!(
                    *count >= prev,
                    "non-monotonic histogram bucket: prev={prev} cur={count}"
                );
                prev = *count;
            }
            assert!(
                snap.count >= prev,
                "histogram count {} < last bucket {prev}",
                snap.count
            );
            std::thread::yield_now();
        }

        for w in writers {
            w.join().unwrap();
        }
        let final_snap = hist.snapshot();
        assert_eq!(final_snap.count, (WRITERS * PER_WRITER) as u64);
    }
}

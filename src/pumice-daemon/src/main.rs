//! Entrypoint for the `pumiced` local sandbox daemon binary.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::doctor::set_default_rootfs_fs;
use pumice_daemon::metrics::{DaemonMetrics, MetricsServer, validate_metrics_addr};
use pumice_daemon::server::DaemonServer;
use pumice_daemon::vmm_proc::pin_process_to_perf_cores;
use tokio::sync::oneshot;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    let config = DaemonConfig::from_cli(args);

    set_default_rootfs_fs(config.rootfs_fs);

    // Pin the daemon process (and all Tokio worker threads created below) to non-LP-E P-cores
    // on hybrid hosts so fork-to-exec and rollback latency do not jitter onto LP-E island cores.
    if let Some(cpus) = pin_process_to_perf_cores() {
        info!(cpus = ?cpus, count = cpus.len(), "pinned pumiced to performance CPU cores");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "failed to build Tokio runtime for pumiced");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        let res = match config.metrics_addr {
            None => DaemonServer::run_until_signal(config).await,
            Some(metrics_addr) => run_with_metrics(config, metrics_addr).await,
        };
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "pumiced exited with error");
                ExitCode::FAILURE
            }
        }
    })
}

async fn run_with_metrics(config: DaemonConfig, metrics_addr: SocketAddr) -> anyhow::Result<()> {
    validate_metrics_addr(metrics_addr)?;
    let bound = DaemonServer::bind(config)?;
    let metrics_server = MetricsServer::bind(
        metrics_addr,
        Some(Arc::clone(bound.manager())),
        DaemonMetrics::global().clone(),
    )
    .await?;
    let (metrics_shutdown_tx, metrics_shutdown_rx) = oneshot::channel::<()>();
    let metrics_task = tokio::spawn(async move {
        metrics_server
            .serve_with_shutdown(async {
                let _ = metrics_shutdown_rx.await;
            })
            .await
    });

    let serve_res = bound.serve_with_shutdown(wait_for_shutdown_signal()).await;
    let _ = metrics_shutdown_tx.send(());
    if let Ok(Err(err)) = metrics_task.await {
        warn!(error = %err, "pumiced metrics HTTP listener exited with error");
    }
    serve_res
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut sigint =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

        tokio::select! {
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("received SIGTERM");
            }
            _ = async {
                if let Some(ref mut s) = sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("received SIGINT");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

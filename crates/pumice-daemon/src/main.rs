//! Entrypoint for the `pumiced` local sandbox daemon binary.

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use pumice_daemon::config::{CliArgs, DaemonConfig, validate_http_agent_token, validate_http_bind};
use pumice_daemon::doctor::set_default_rootfs_fs;
use pumice_daemon::http_gateway::HttpGatewayServer;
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
        let res = run_daemon(config).await;
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "pumiced exited with error");
                ExitCode::FAILURE
            }
        }
    })
}

async fn run_daemon(config: DaemonConfig) -> anyhow::Result<()> {
    if let Some(metrics_addr) = config.metrics_addr {
        validate_metrics_addr(metrics_addr)?;
    }
    if let Some(http_addr) = config.http_addr {
        validate_http_bind(
            http_addr,
            config.http_allow_remote,
            config.http_auth_token.as_deref(),
        )?;
        validate_http_agent_token(config.http_agent_token.as_deref())?;
        if let (Some(op), Some(ag)) = (
            config.http_auth_token.as_deref(),
            config.http_agent_token.as_deref(),
        ) && op == ag
        {
            anyhow::bail!("--http-agent-token must differ from --http-auth-token");
        }
    }
    if config.metrics_addr.is_none() && config.http_addr.is_none() {
        return DaemonServer::run_until_signal(config).await;
    }

    let metrics_addr = config.metrics_addr;
    let http_addr = config.http_addr;
    let http_auth_token = config.http_auth_token.clone();
    let http_allow_remote = config.http_allow_remote;
    let http_agent_token = config.http_agent_token.clone();

    let bound = DaemonServer::bind(config)?;
    let metrics_server = match metrics_addr {
        Some(addr) => Some(
            MetricsServer::bind(
                addr,
                Some(Arc::clone(bound.manager())),
                DaemonMetrics::global().clone(),
            )
            .await?,
        ),
        None => None,
    };
    let http_server = match http_addr {
        Some(addr) => Some(
            HttpGatewayServer::bind_with_options(
                addr,
                Arc::clone(bound.manager()),
                http_auth_token,
                http_allow_remote,
                http_agent_token,
            )
            .await?,
        ),
        None => None,
    };

    let metrics_handle = metrics_server.map(|server| {
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .serve_with_shutdown(async {
                    let _ = rx.await;
                })
                .await
        });
        (tx, task)
    });

    let http_handle = http_server.map(|server| {
        let (tx, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .serve_with_shutdown(async {
                    let _ = rx.await;
                })
                .await
        });
        (tx, task)
    });

    let serve_res = bound.serve_with_shutdown(wait_for_shutdown_signal()).await;

    if let Some((tx, task)) = http_handle {
        let _ = tx.send(());
        if let Ok(Err(err)) = task.await {
            warn!(error = %err, "pumiced HTTP gateway listener exited with error");
        }
    }
    if let Some((tx, task)) = metrics_handle {
        let _ = tx.send(());
        if let Ok(Err(err)) = task.await {
            warn!(error = %err, "pumiced metrics HTTP listener exited with error");
        }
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

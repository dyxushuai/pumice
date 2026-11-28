//! Entrypoint for the `pumiced` local sandbox daemon binary.

use std::process::ExitCode;

use clap::Parser;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::doctor::set_default_rootfs_fs;
use pumice_daemon::server::DaemonServer;
use pumice_daemon::vmm_proc::pin_process_to_perf_cores;
use tracing::{error, info};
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
        match DaemonServer::run_until_signal(config).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                error!(error = %err, "pumiced exited with error");
                ExitCode::FAILURE
            }
        }
    })
}

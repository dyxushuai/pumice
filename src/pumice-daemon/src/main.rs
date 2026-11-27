//! Entrypoint for the `pumiced` local sandbox daemon binary.

use std::process::ExitCode;

use clap::Parser;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::server::DaemonServer;
use tracing::error;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    let config = DaemonConfig::from_cli(args);

    match DaemonServer::run_until_signal(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "pumiced exited with error");
            ExitCode::FAILURE
        }
    }
}

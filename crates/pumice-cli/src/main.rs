use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    pumice_cli::run_from_env().await
}

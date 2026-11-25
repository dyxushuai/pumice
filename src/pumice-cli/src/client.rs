//! UDS gRPC client and runtime path helpers for `pumiced`.

use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use hyper_util::rt::TokioIo;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

/// Default filename for the daemon Unix domain socket.
pub const DEFAULT_SOCKET_NAME: &str = "pumiced.sock";

/// Default filename for the daemon PID file.
pub const DEFAULT_PID_NAME: &str = "pumiced.pid";

/// Default filename for background daemon stderr log.
pub const DEFAULT_LOG_NAME: &str = "pumiced.log";

/// Type alias for the generated tonic gRPC client.
pub type RpcClient = SandboxServiceClient<Channel>;

/// Resolve the default UDS socket path using `$XDG_RUNTIME_DIR/pumice/pumiced.sock`
/// (falling back to `/tmp/pumice-<euid>/pumiced.sock`).
#[must_use]
pub fn default_socket_path() -> PathBuf {
    if let Ok(xdg_runtime) = env::var("XDG_RUNTIME_DIR")
        && !xdg_runtime.is_empty()
    {
        return PathBuf::from(xdg_runtime)
            .join("pumice")
            .join(DEFAULT_SOCKET_NAME);
    }

    // SAFETY: `geteuid` is always safe and has no preconditions.
    let euid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/pumice-{euid}")).join(DEFAULT_SOCKET_NAME)
}

/// Resolve the socket path from an explicit CLI override, `PUMICE_SOCKET`, or default.
#[must_use]
pub fn resolve_socket_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_SOCKET")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    default_socket_path()
}

/// Resolve the default offline assets directory:
/// `$PUMICE_ASSETS_DIR` -> `$XDG_DATA_HOME/pumice/assets/default`
/// -> `$HOME/.local/share/pumice/assets/default`.
#[must_use]
pub fn resolve_assets_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_ASSETS_DIR")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    if let Ok(xdg_data) = env::var("XDG_DATA_HOME")
        && !xdg_data.is_empty()
    {
        return PathBuf::from(xdg_data)
            .join("pumice")
            .join("assets")
            .join("default");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("pumice")
            .join("assets")
            .join("default");
    }
    PathBuf::from(".local/share/pumice/assets/default")
}

/// Derive the daemon PID file path alongside the socket path.
#[must_use]
pub fn pid_file_for_socket(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join(DEFAULT_PID_NAME)
}

/// Derive the daemon log file path alongside the socket path.
#[must_use]
pub fn log_file_for_socket(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join(DEFAULT_LOG_NAME)
}

/// Connect a tonic `SandboxServiceClient` over a local Unix domain socket.
pub async fn connect_uds(socket_path: &Path) -> Result<RpcClient> {
    let path = socket_path.to_path_buf();
    let endpoint = Endpoint::try_from("http://[::]:50051")
        .context("failed to build placeholder tonic endpoint")?
        .connect_timeout(Duration::from_secs(5));

    let channel = endpoint
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(&path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .with_context(|| {
            format!(
                "failed to connect to pumiced UDS at {} (is pumiced running? try `pumice daemon start`)",
                socket_path.display()
            )
        })?;

    Ok(SandboxServiceClient::new(channel))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_socket_prefers_explicit_path() {
        let p = resolve_socket_path(Some(Path::new("/tmp/custom-pumice.sock")));
        assert_eq!(p, PathBuf::from("/tmp/custom-pumice.sock"));
    }

    #[test]
    fn pid_and_log_paths_share_socket_parent() {
        let sock = Path::new("/run/user/1000/pumice/pumiced.sock");
        assert_eq!(
            pid_file_for_socket(sock),
            PathBuf::from("/run/user/1000/pumice/pumiced.pid")
        );
        assert_eq!(
            log_file_for_socket(sock),
            PathBuf::from("/run/user/1000/pumice/pumiced.log")
        );
    }
}

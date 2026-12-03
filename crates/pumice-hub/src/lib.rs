//! Multi-host microVM fleet control plane (`pumice-hub`) for Pumice.

pub mod api;
pub mod auth;
pub mod config;
pub mod host_client;
pub mod poller;
pub mod proxy;
pub mod scheduler;
pub mod state;
pub mod store;
pub mod tunnel;
pub mod warm;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::info;

use api::{HubState, build_router};
use auth::oidc::OidcVerifier;
use config::{HubConfig, validate_hub_bind};
use host_client::HostHttpClient;
use poller::spawn_background_loops;
use store::FleetStore;
use store::sqlite::SqliteFleetStore;

/// Bound `pumice-hub` HTTP control plane server with background poller and reaper tasks.
#[derive(Debug)]
pub struct HubServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: HubState,
}

impl HubServer {
    /// Bind `pumice-hub` opening an embedded SQLite WAL database at `config.db_path`.
    ///
    /// # Errors
    /// Returns an error if bind validation, SQLite initialization, or TCP binding fails.
    pub async fn bind(config: HubConfig) -> Result<Self> {
        let store: Arc<dyn FleetStore> = Arc::new(
            SqliteFleetStore::open(&config.db_path)
                .map_err(|e| anyhow::anyhow!("open hub SQLite DB: {e}"))?,
        );
        Self::bind_with_store(config, store).await
    }

    /// Bind `pumice-hub` using a caller-supplied [`FleetStore`] (useful for in-memory tests).
    ///
    /// # Errors
    /// Returns an error if bind validation or TCP binding fails.
    pub async fn bind_with_store(config: HubConfig, store: Arc<dyn FleetStore>) -> Result<Self> {
        validate_hub_bind(
            config.bind,
            config.allow_remote,
            config.bootstrap_admin_token.as_deref(),
        )?;
        let listener = TcpListener::bind(config.bind)
            .await
            .with_context(|| format!("failed to bind pumice-hub on {}", config.bind))?;
        let local_addr = listener.local_addr()?;

        let http = HostHttpClient::new();
        let oidc = Arc::new(OidcVerifier::new(
            config.oidc_issuer.clone(),
            config.oidc_audience.clone(),
            config.oidc_jwks_url.clone(),
            Duration::from_secs(config.jwks_refresh_cooldown_secs),
            http.clone(),
        ));
        let state = HubState::new(store, http, oidc, config);

        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    /// Actual bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shared hub state (useful for unit/E2E tests triggering `poll_once` or seeding JWKS).
    #[must_use]
    pub const fn state(&self) -> &HubState {
        &self.state
    }

    /// Serve HTTP requests and run background host polling & lease reaping until `shutdown` fires.
    ///
    /// # Errors
    /// Returns an error if Axum serving fails.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let (stop_tx, stop_rx) = watch::channel(false);
        let bg = spawn_background_loops(self.state.clone(), stop_rx);
        let app = build_router(self.state.clone());

        info!(addr = %self.local_addr, "pumice-hub fleet control plane listening");
        let serve_res = axum::serve(self.listener, app)
            .with_graceful_shutdown(async move {
                shutdown.await;
                let _ = stop_tx.send(true);
            })
            .await
            .context("pumice-hub server failed");

        let _ = bg.await;
        serve_res
    }
}

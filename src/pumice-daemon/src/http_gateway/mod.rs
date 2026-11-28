//! Loopback-only HTTP/1.1 + OpenAPI 3.1.0 REST/JSON gateway for `pumiced`.
//!
//! Delegates all sandbox, checkpoint, disk, and workspace operations directly to
//! [`SandboxServiceImpl`] so gRPC and HTTP share one canonical implementation.

mod convert;
mod handlers_io;
mod handlers_resources;
mod handlers_sandbox;
pub mod openapi;
mod openapi_schemas;
mod openapi_schemas_resources;
pub mod types;
mod types_endpoints;

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::handler::Handler;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    GetCapabilitiesRequest, ListCheckpointsRequest, ListSandboxesRequest, SandboxState,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tonic::Request as TonicRequest;
use tracing::info;

pub use crate::config::{validate_http_addr, validate_http_auth_token};
use crate::sandbox::SandboxManager;
use crate::service::SandboxServiceImpl;
pub use handlers_io::MAX_FILE_COPY_UPLOAD_BYTES;
use handlers_io::{handle_copy_from_sandbox, handle_copy_to_sandbox, handle_run_command_stream};
use handlers_resources::{
    handle_clone_disk, handle_create_disk, handle_delete_disk, handle_delete_workspace_branch,
    handle_diff_workspace, handle_fork_workspace_branch, handle_get_disk, handle_list_disks,
    handle_list_workspace_branches, handle_merge_back_workspace, handle_rollback_disk,
    handle_snapshot_disk, handle_snapshot_workspace, handle_sync_workspace_from,
    handle_sync_workspace_to,
};
use handlers_sandbox::{
    handle_close_pty_session, handle_create_checkpoint, handle_create_sandbox, handle_fork_sandbox,
    handle_get_sandbox, handle_list_checkpoints, handle_list_pty_sessions, handle_list_sandboxes,
    handle_reload_secrets, handle_remove_checkpoint, handle_remove_sandbox,
    handle_rollback_sandbox, handle_run_command, handle_update_sandbox_network,
};
use types::{
    CapabilitiesResponseJson, HealthzResponse, HostDiagnosticsJson, HttpGatewayError, JsonResponse,
};

/// Maximum accepted HTTP request body size (4 MiB).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
struct GatewayState {
    service: SandboxServiceImpl,
    manager: Arc<SandboxManager>,
    auth_token_digest: Option<([u8; 32], usize)>,
}

impl std::fmt::Debug for GatewayState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayState")
            .field("auth_token_configured", &self.auth_token_digest.is_some())
            .finish_non_exhaustive()
    }
}

fn token_digest(token: &str) -> ([u8; 32], usize) {
    (Sha256::digest(token.as_bytes()).into(), token.len())
}

/// Loopback-bound HTTP/OpenAPI 3.1.0 gateway server.
#[derive(Debug)]
pub struct HttpGatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: GatewayState,
}

impl HttpGatewayServer {
    /// Bind the HTTP gateway listener on `addr` (enforced loopback-only).
    ///
    /// # Errors
    /// Returns an error if `addr` is non-loopback, `auth_token` is empty, or binding fails.
    pub async fn bind(
        addr: SocketAddr,
        manager: Arc<SandboxManager>,
        auth_token: Option<String>,
    ) -> Result<Self> {
        validate_http_addr(addr)?;
        validate_http_auth_token(auth_token.as_deref())?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind HTTP gateway listener on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("failed to query bound HTTP gateway listener address")?;
        let state = GatewayState {
            service: SandboxServiceImpl::new(Arc::clone(&manager)),
            manager,
            auth_token_digest: auth_token.as_deref().map(token_digest),
        };
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    /// Return the actual bound socket address (useful when binding `:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Build the configured Axum [`Router`] (useful for in-process `tower::ServiceExt` tests).
    pub fn router(manager: Arc<SandboxManager>, auth_token: Option<String>) -> Router {
        let state = GatewayState {
            service: SandboxServiceImpl::new(Arc::clone(&manager)),
            manager,
            auth_token_digest: auth_token.as_deref().map(token_digest),
        };
        build_router(state)
    }

    /// Serve HTTP requests until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let Self {
            listener,
            local_addr,
            state,
        } = self;
        let auth_enabled = state.auth_token_digest.is_some();
        info!(
            addr = %local_addr,
            auth_enabled,
            "pumiced loopback HTTP/OpenAPI gateway listening"
        );
        let app = build_router(state);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
            .context("HTTP gateway server failed")
    }
}

fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route("/v1/healthz", get(handle_healthz))
        .route("/openapi.json", get(handle_openapi))
        .route("/v1/capabilities", get(handle_capabilities))
        .route(
            "/v1/sandboxes",
            get(handle_list_sandboxes).post(handle_create_sandbox),
        )
        .route(
            "/v1/sandboxes/{id}",
            get(handle_get_sandbox).delete(handle_remove_sandbox),
        )
        .route("/v1/sandboxes/{id}/run", post(handle_run_command))
        .route(
            "/v1/sandboxes/{id}/run/stream",
            post(handle_run_command_stream),
        )
        .route(
            "/v1/sandboxes/{id}/files",
            get(handle_copy_from_sandbox)
                .put(handle_copy_to_sandbox.layer(DefaultBodyLimit::disable())),
        )
        .route("/v1/sandboxes/{id}/rollback", post(handle_rollback_sandbox))
        .route(
            "/v1/sandboxes/{id}/checkpoints",
            post(handle_create_checkpoint),
        )
        .route(
            "/v1/sandboxes/{id}/network",
            put(handle_update_sandbox_network),
        )
        .route(
            "/v1/sandboxes/{id}/reload-secrets",
            post(handle_reload_secrets),
        )
        .route(
            "/v1/sandboxes/{id}/pty-sessions",
            get(handle_list_pty_sessions),
        )
        .route(
            "/v1/sandboxes/{id}/pty-sessions/{session_id}",
            delete(handle_close_pty_session),
        )
        .route("/v1/checkpoints", get(handle_list_checkpoints))
        .route("/v1/checkpoints/{id}/fork", post(handle_fork_sandbox))
        .route("/v1/checkpoints/{id}", delete(handle_remove_checkpoint))
        .route("/v1/disks", get(handle_list_disks).post(handle_create_disk))
        .route(
            "/v1/disks/{id}",
            get(handle_get_disk).delete(handle_delete_disk),
        )
        .route("/v1/disks/{id}/snapshot", post(handle_snapshot_disk))
        .route("/v1/disks/{id}/clone", post(handle_clone_disk))
        .route("/v1/disks/{id}/rollback", post(handle_rollback_disk))
        .route(
            "/v1/workspaces/branches",
            get(handle_list_workspace_branches),
        )
        .route("/v1/workspaces/snapshot", post(handle_snapshot_workspace))
        .route("/v1/workspaces/fork", post(handle_fork_workspace_branch))
        .route(
            "/v1/workspaces/branches/{*branch}",
            delete(handle_delete_workspace_branch),
        )
        .route("/v1/workspaces/diff", post(handle_diff_workspace))
        .route("/v1/workspaces/sync-to", post(handle_sync_workspace_to))
        .route("/v1/workspaces/sync-from", post(handle_sync_workspace_from))
        .route(
            "/v1/workspaces/merge-back",
            post(handle_merge_back_workspace),
        )
        .fallback(handle_not_found)
        .method_not_allowed_fallback(handle_method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            bearer_auth_middleware,
        ))
        .with_state(state)
}

/// Constant-time token comparison over SHA-256 digests so neither token bytes nor length leak.
fn constant_time_digest_eq(
    expected_digest: &[u8; 32],
    expected_len: usize,
    provided: &str,
) -> bool {
    let provided_digest: [u8; 32] = Sha256::digest(provided.as_bytes()).into();
    let mut diff = 0u8;
    for (a, b) in expected_digest.iter().zip(provided_digest.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0 && expected_len == provided.len()
}

#[cfg(test)]
fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let (digest, len) = token_digest(expected);
    constant_time_digest_eq(&digest, len, provided)
}

async fn bearer_auth_middleware(
    State(state): State<GatewayState>,
    req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == "/v1/healthz" {
        return next.run(req).await;
    }
    let Some((expected_digest, expected_len)) = state.auth_token_digest else {
        return next.run(req).await;
    };

    let mut auth_headers = req.headers().get_all(AUTHORIZATION).iter();
    let Some(header_val) = auth_headers.next() else {
        return HttpGatewayError::unauthenticated("missing bearer token").into_response();
    };
    if auth_headers.next().is_some() {
        return HttpGatewayError::unauthenticated("multiple Authorization headers").into_response();
    }
    let Ok(header_str) = header_val.to_str() else {
        return HttpGatewayError::unauthenticated("invalid Authorization header").into_response();
    };
    let Some((scheme, provided)) = header_str.split_once(' ') else {
        return HttpGatewayError::unauthenticated("Authorization header must use Bearer scheme")
            .into_response();
    };
    if !scheme.eq_ignore_ascii_case("Bearer")
        || provided.is_empty()
        || !constant_time_digest_eq(&expected_digest, expected_len, provided)
    {
        return HttpGatewayError::unauthenticated("invalid bearer token").into_response();
    }

    next.run(req).await
}

async fn handle_not_found() -> HttpGatewayError {
    HttpGatewayError::not_found("route not found")
}

async fn handle_method_not_allowed() -> HttpGatewayError {
    HttpGatewayError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_argument",
        "method not allowed",
    )
}

async fn handle_healthz() -> JsonResponse<HealthzResponse> {
    JsonResponse(HealthzResponse { status: "ok" })
}

async fn handle_openapi() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )],
        openapi::openapi_json_str(),
    )
}

async fn handle_capabilities(
    State(state): State<GatewayState>,
) -> Result<JsonResponse<CapabilitiesResponseJson>, HttpGatewayError> {
    let caps = state
        .service
        .get_capabilities(TonicRequest::new(GetCapabilitiesRequest {}))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let host = state.manager.host_status();
    let cfg = state.manager.config();

    let active_states = [
        SandboxState::Starting as i32,
        SandboxState::Ready as i32,
        SandboxState::Running as i32,
        SandboxState::Checkpointing as i32,
        SandboxState::RollingBack as i32,
    ];
    let active_sandboxes = state
        .service
        .list_sandboxes(TonicRequest::new(ListSandboxesRequest {
            states: active_states.to_vec(),
            label_selector: HashMap::new(),
            parent_checkpoint_id: String::new(),
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner()
        .sandboxes
        .len();
    let stored_checkpoints = state
        .service
        .list_checkpoints(TonicRequest::new(ListCheckpointsRequest::default()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner()
        .checkpoints
        .len();
    let spare_pool_warm = state.manager.spare_pool().warm_count().await;

    Ok(JsonResponse(CapabilitiesResponseJson {
        kvm_available: caps.kvm_available,
        kvm_device_path: cfg.kvm_path.display().to_string(),
        firecracker_bin: host.firecracker_bin.map(|p| p.display().to_string()),
        assets_dir: cfg.assets_dir.display().to_string(),
        assets_valid: caps.assets_ready,
        daemon_version: caps.daemon_version,
        api_version: caps.api_version,
        capability_flags: caps.capabilities.unwrap_or_default().into(),
        active_sandboxes: u64::try_from(active_sandboxes).unwrap_or(u64::MAX),
        stored_checkpoints: u64::try_from(stored_checkpoints).unwrap_or(u64::MAX),
        spare_pool_warm: u64::try_from(spare_pool_warm).unwrap_or(u64::MAX),
        rootfs_fs_mode: cfg.rootfs_fs.as_str().to_string(),
        host: HostDiagnosticsJson {
            host_arch: caps.host_arch,
            wire_protocol_version: caps.wire_protocol_version,
            asset_version: caps.asset_version,
            assets_ready: caps.assets_ready,
            kvm_error: host.kvm_error,
            assets_error: host.assets_error,
            default_vcpu_count: caps.default_vcpu_count,
            default_mem_size_mib: caps.default_mem_size_mib,
            default_command_timeout_ms: caps.default_command_timeout_ms,
            cgroup: host.cgroup,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::encode_base64;

    #[test]
    fn constant_time_token_eq_matches_only_exact_tokens() {
        assert!(constant_time_token_eq(
            "secret-token-123",
            "secret-token-123"
        ));
        assert!(!constant_time_token_eq(
            "secret-token-123",
            "secret-token-124"
        ));
        assert!(!constant_time_token_eq(
            "secret-token-123",
            "secret-token-12"
        ));
        assert!(!constant_time_token_eq("secret-token-123", ""));
    }

    #[test]
    fn base64_encodes_standard_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64(&[0xff, 0x00, 0xfe]), "/wD+");
    }

    #[test]
    fn tonic_status_maps_to_expected_http_codes_and_envelopes() {
        let cases = [
            (
                tonic::Status::invalid_argument("bad"),
                StatusCode::BAD_REQUEST,
                "invalid_argument",
            ),
            (
                tonic::Status::unauthenticated("no"),
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
            ),
            (
                tonic::Status::not_found("missing"),
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                tonic::Status::already_exists("dup"),
                StatusCode::CONFLICT,
                "already_exists",
            ),
            (
                tonic::Status::failed_precondition("busy"),
                StatusCode::PRECONDITION_FAILED,
                "failed_precondition",
            ),
            (
                tonic::Status::resource_exhausted("limit"),
                StatusCode::TOO_MANY_REQUESTS,
                "resource_exhausted",
            ),
            (
                tonic::Status::deadline_exceeded("slow"),
                StatusCode::GATEWAY_TIMEOUT,
                "deadline_exceeded",
            ),
            (
                tonic::Status::internal("boom"),
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            ),
        ];
        for (status, expected_http, expected_code) in cases {
            let err = HttpGatewayError::from(status);
            assert_eq!(err.status, expected_http);
            assert_eq!(err.code, expected_code);
        }
    }
}

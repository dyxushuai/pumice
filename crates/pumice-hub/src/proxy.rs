//! Strict lease-scoped reverse proxy forwarding public requests to target `pumiced` hosts.

use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::auth::HubPrincipal;
use crate::state::{AccessMode, LeaseState};

use crate::api::{ApiError, HubState};

const MAX_PROXY_REQ_BYTES: usize = 64 * 1024 * 1024;

/// Validate that `tail` matches the exact subset of `pumiced` routes allowed for a Lease token.
///
/// Rejects path traversal segments (`..`) and routes outside the lease's bound sandbox.
pub(crate) fn validate_lease_proxy_tail(
    method: &Method,
    tail: &str,
    bound_sandbox_id: &str,
) -> Result<(), &'static str> {
    let trimmed = tail.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("empty or malformed proxy path");
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|s| *s == ".." || s.is_empty()) {
        return Err("invalid path segment in proxy target");
    }

    match (method, segments.as_slice()) {
        (&Method::GET, ["v1", "sandboxes", id])
        | (&Method::POST, ["v1", "sandboxes", id, "run"])
        | (&Method::POST, ["v1", "sandboxes", id, "run", "stream"])
        | (&Method::GET | &Method::PUT, ["v1", "sandboxes", id, "files"])
        | (&Method::POST, ["v1", "sandboxes", id, "rollback"]) => {
            if *id == bound_sandbox_id {
                Ok(())
            } else {
                Err("proxy path targets a different sandbox_id")
            }
        }
        (&Method::POST, ["v1", "cas", "missing-blobs"])
        | (&Method::PUT | &Method::GET, ["v1", "cas", "blobs", _])
        | (&Method::POST, ["v1", "cas", "commits"])
        | (&Method::POST, ["v1", "cas", "export-delta"])
        | (&Method::POST, ["mcp"]) => Ok(()),
        _ => Err("endpoint is not permitted through lease proxy"),
    }
}

pub(super) async fn handle_lease_proxy(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path((lease_id, tail)): Path<(String, String)>,
    req: Request,
) -> Result<Response, ApiError> {
    let lease = state
        .store_call({
            let id = lease_id.clone();
            move |s| s.get_lease(&id)
        })
        .await
        .map_err(ApiError::from_store)?;

    if lease.org_id != principal.org_id() {
        return Err(ApiError::forbidden(
            "lease belongs to a different organization",
        ));
    }
    if lease.access_mode == AccessMode::Direct {
        return Err(ApiError::forbidden(
            "lease access_mode is DIRECT; hub reverse proxy is disabled",
        ));
    }
    if lease.state != LeaseState::Running {
        return Err(ApiError::conflict(
            "lease_not_running",
            format!("lease `{lease_id}` is in state `{}`", lease.state),
        ));
    }

    let bound_sandbox = lease
        .sandbox_id
        .as_deref()
        .ok_or_else(|| ApiError::internal("running lease missing sandbox_id"))?;
    let host_id = lease
        .host_id
        .clone()
        .ok_or_else(|| ApiError::internal("running lease missing host_id"))?;

    validate_lease_proxy_tail(req.method(), &tail, bound_sandbox).map_err(ApiError::forbidden)?;

    let lease_bearer = state.get_proxy_token(&lease_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::GONE,
            "lease_token_unavailable",
            "host lease token is no longer cached in hub memory",
        )
    })?;

    let host = state
        .store_call(move |s| s.get_host(&host_id))
        .await
        .map_err(ApiError::from_store)?;

    let method = req.method().clone();
    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let path_and_query = match req.uri().query() {
        Some(q) => format!("/{tail}?{q}"),
        None => format!("/{tail}"),
    };
    let body_bytes: Bytes = axum::body::to_bytes(req.into_body(), MAX_PROXY_REQ_BYTES)
        .await
        .map_err(|e| ApiError::bad_request(format!("failed reading request body: {e}")))?;

    let upstream = state
        .http
        .forward_proxy(
            &host,
            method,
            &path_and_query,
            &lease_bearer,
            content_type.as_deref(),
            body_bytes,
        )
        .await
        .map_err(|e| ApiError::bad_gateway(format!("upstream proxy call failed: {e}")))?;

    let mut resp = (upstream.status, upstream.body).into_response();
    if let Some(ct) = upstream.content_type
        && let Ok(val) = HeaderValue::from_str(&ct)
    {
        resp.headers_mut().insert(CONTENT_TYPE, val);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_allowed_and_forbidden_proxy_paths() {
        validate_lease_proxy_tail(&Method::GET, "v1/sandboxes/sb-1", "sb-1").unwrap();
        validate_lease_proxy_tail(&Method::POST, "v1/sandboxes/sb-1/run", "sb-1").unwrap();
        validate_lease_proxy_tail(&Method::PUT, "v1/sandboxes/sb-1/files", "sb-1").unwrap();
        validate_lease_proxy_tail(&Method::POST, "v1/sandboxes/sb-1/rollback", "sb-1").unwrap();
        validate_lease_proxy_tail(&Method::POST, "v1/cas/commits", "sb-1").unwrap();
        validate_lease_proxy_tail(&Method::POST, "mcp", "sb-1").unwrap();

        let _ = validate_lease_proxy_tail(&Method::GET, "v1/sandboxes/sb-2", "sb-1").unwrap_err();
        let _ = validate_lease_proxy_tail(&Method::GET, "v1/node/status", "sb-1").unwrap_err();
        let _ = validate_lease_proxy_tail(&Method::POST, "v1/lease-tokens", "sb-1").unwrap_err();
        let _ = validate_lease_proxy_tail(&Method::GET, "v1/sandboxes/../node/status", "sb-1")
            .unwrap_err();
    }
}

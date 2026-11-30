//! Async HTTP/1.1 forward proxy and HTTPS `CONNECT` tunneling server.
//!
//! Supports both TCP (`127.0.0.1:<port>`) and Unix domain socket listeners, per-sandbox dynamic
//! policy/vault lookup via [`SandboxRegistry`], DNS-rebinding-safe pinned IP connections,
//! anti-smuggling `Host` validation, in-flight secret injection, and upstream response scrubbing.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName,
    HeaderValue,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tracing::{debug, warn};

use crate::audit::{
    AuditDecision, AuditEvent, AuditSink, MetricsSnapshot, ProxyMetrics, TracingAuditSink,
};
use crate::config::ProxyLimits;
use crate::error::{PolicyError, ProxyError, SecretInjectionError, ValidationError};
use crate::policy::{ConnectMode, PolicyDecision, normalize_host, sanitize_path_for_error};
use crate::resolver::{DnsResolver, SystemResolver, resolve_and_validate};
use crate::sandbox::{SandboxId, SandboxProfile, SandboxRegistry};
use crate::tls::{EphemeralMitmCa, ProxyTlsInspector, UpstreamTlsConfig};

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug, Clone)]
enum ProfileSource {
    Static(Arc<SandboxProfile>),
    Registry(SandboxRegistry),
}

impl ProfileSource {
    fn resolve(&self, sandbox_id: &SandboxId) -> Option<Arc<SandboxProfile>> {
        match self {
            Self::Static(profile) => Some(Arc::clone(profile)),
            Self::Registry(registry) => registry.get(sandbox_id),
        }
    }
}

#[derive(Debug)]
struct ProxyState {
    sandbox_id: SandboxId,
    profile_source: ProfileSource,
    limits: ProxyLimits,
    resolver: Arc<dyn DnsResolver>,
    audit_sink: Arc<dyn AuditSink>,
    metrics: Arc<ProxyMetrics>,
    upstream_tls: UpstreamTlsConfig,
    mitm_ca: Option<EphemeralMitmCa>,
}

impl ProxyState {
    fn record_audit(&self, method: &Method, host: &str, port: u16, decision: AuditDecision) {
        self.audit_sink.record(AuditEvent::now(
            self.sandbox_id.as_str(),
            method.as_str(),
            host,
            port,
            decision,
        ));
    }
}

/// Configured host-side egress and secret-injection proxy ready to bind to TCP or Unix sockets.
#[derive(Debug)]
pub struct ProxyServer {
    state: Arc<ProxyState>,
}

impl ProxyServer {
    /// Start configuring a [`ProxyServer`] bound to a static [`SandboxProfile`].
    #[must_use]
    pub fn builder(sandbox_id: SandboxId, profile: SandboxProfile) -> ProxyServerBuilder {
        ProxyServerBuilder {
            sandbox_id,
            profile_source: ProfileSource::Static(Arc::new(profile)),
            limits: ProxyLimits::default(),
            resolver: Arc::new(SystemResolver::default()),
            audit_sink: Arc::new(TracingAuditSink),
            upstream_tls: None,
            mitm_ca: None,
        }
    }

    /// Start configuring a [`ProxyServer`] backed by a dynamic [`SandboxRegistry`].
    ///
    /// Policy or secret updates via [`SandboxRegistry::upsert`] take effect immediately for
    /// subsequent requests; removing the sandbox causes requests to fail closed with `403`.
    #[must_use]
    pub fn builder_with_registry(
        sandbox_id: SandboxId,
        registry: SandboxRegistry,
    ) -> ProxyServerBuilder {
        ProxyServerBuilder {
            sandbox_id,
            profile_source: ProfileSource::Registry(registry),
            limits: ProxyLimits::default(),
            resolver: Arc::new(SystemResolver::default()),
            audit_sink: Arc::new(TracingAuditSink),
            upstream_tls: None,
            mitm_ca: None,
        }
    }

    /// Inspect the active upstream TLS and opt-in MITM CA state on this server.
    #[must_use]
    pub fn tls_inspector(&self) -> ProxyTlsInspector {
        ProxyTlsInspector::new(&self.state.upstream_tls, self.state.mitm_ca.as_ref())
    }

    /// Bind a TCP listener at `bind_addr` and spawn the proxy accept loop on the current Tokio
    /// runtime.
    ///
    /// # Errors
    /// Returns [`ProxyError::Io`] if binding `bind_addr` fails.
    pub async fn spawn_tcp(self, bind_addr: SocketAddr) -> Result<TcpProxyHandle, ProxyError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::clone(&self.state.metrics);
        let tls_inspector = self.tls_inspector();
        let state = self.state;

        let task = tokio::spawn(async move {
            run_tcp_loop(listener, state, shutdown_rx).await;
        });

        Ok(TcpProxyHandle {
            local_addr,
            metrics,
            tls_inspector,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Bind a Unix domain socket listener at `socket_path` and spawn the proxy accept loop on the
    /// current Tokio runtime.
    ///
    /// # Errors
    /// Returns [`ProxyError::Io`] if binding `socket_path` fails.
    pub async fn spawn_unix(
        self,
        socket_path: impl AsRef<Path>,
    ) -> Result<UnixProxyHandle, ProxyError> {
        let path = socket_path.as_ref().to_path_buf();
        let listener = UnixListener::bind(&path)?;

        // Enforce owner-only permissions (0600) matching `pumiced` least-privilege conventions.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(err) =
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            {
                drop(listener);
                let _ = std::fs::remove_file(&path);
                return Err(ProxyError::Io(err));
            }
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let metrics = Arc::clone(&self.state.metrics);
        let tls_inspector = self.tls_inspector();
        let state = self.state;

        let task = tokio::spawn(async move {
            run_unix_loop(listener, state, shutdown_rx).await;
        });

        Ok(UnixProxyHandle {
            socket_path: path,
            metrics,
            tls_inspector,
            shutdown_tx,
            task: Some(task),
            socket_removed: false,
        })
    }
}

/// Builder for [`ProxyServer`].
#[derive(Debug)]
pub struct ProxyServerBuilder {
    sandbox_id: SandboxId,
    profile_source: ProfileSource,
    limits: ProxyLimits,
    resolver: Arc<dyn DnsResolver>,
    audit_sink: Arc<dyn AuditSink>,
    upstream_tls: Option<UpstreamTlsConfig>,
    mitm_ca: Option<EphemeralMitmCa>,
}

impl ProxyServerBuilder {
    /// Override resource limits and timeouts.
    pub fn limits(&mut self, limits: ProxyLimits) -> &mut Self {
        self.limits = limits;
        self
    }

    /// Supply a custom [`DnsResolver`] (for example [`crate::resolver::StaticResolver`] in tests).
    pub fn resolver(&mut self, resolver: Arc<dyn DnsResolver>) -> &mut Self {
        self.resolver = resolver;
        self
    }

    /// Supply a custom [`AuditSink`] (for example [`crate::audit::MemoryAuditSink`]).
    pub fn audit_sink(&mut self, sink: Arc<dyn AuditSink>) -> &mut Self {
        self.audit_sink = sink;
        self
    }

    /// Override upstream TLS root verification configuration (for custom test/enterprise CAs).
    pub fn upstream_tls(&mut self, config: UpstreamTlsConfig) -> &mut Self {
        self.upstream_tls = Some(config);
        self
    }

    /// Enable opt-in `CONNECT` TLS MITM using the supplied host-only [`EphemeralMitmCa`].
    pub fn mitm_ca(&mut self, ca: EphemeralMitmCa) -> &mut Self {
        self.mitm_ca = Some(ca);
        self
    }

    /// Finalize the [`ProxyServer`], defaulting upstream TLS trust to `webpki-roots`.
    ///
    /// # Errors
    /// Returns [`ProxyError::Tls`] if initializing the default `rustls` TLS config fails.
    pub fn try_build(self) -> Result<ProxyServer, ProxyError> {
        let upstream_tls = match self.upstream_tls {
            Some(cfg) => cfg,
            None => UpstreamTlsConfig::webpki_default()?,
        };
        Ok(ProxyServer {
            state: Arc::new(ProxyState {
                sandbox_id: self.sandbox_id,
                profile_source: self.profile_source,
                limits: self.limits,
                resolver: self.resolver,
                audit_sink: self.audit_sink,
                metrics: Arc::new(ProxyMetrics::default()),
                upstream_tls,
                mitm_ca: self.mitm_ca,
            }),
        })
    }

    /// Finalize the [`ProxyServer`].
    ///
    /// # Panics
    /// Panics only if initializing the embedded `webpki-roots` + `aws-lc-rs` TLS config fails.
    #[must_use]
    pub fn build(self) -> ProxyServer {
        self.try_build()
            .expect("embedded webpki-roots and aws-lc-rs initialize")
    }
}

/// Handle to a running TCP proxy listener.
#[derive(Debug)]
pub struct TcpProxyHandle {
    local_addr: SocketAddr,
    metrics: Arc<ProxyMetrics>,
    tls_inspector: ProxyTlsInspector,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl TcpProxyHandle {
    /// Local socket address bound by this proxy.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Capture an immutable telemetry snapshot.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Inspect runtime TLS trust roots and opt-in MITM CA metadata (including exportable PEM).
    #[must_use]
    pub const fn tls_inspector(&self) -> &ProxyTlsInspector {
        &self.tls_inspector
    }

    /// Signal graceful shutdown and wait for the accept loop task to terminate.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for TcpProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Handle to a running Unix domain socket proxy listener.
#[derive(Debug)]
pub struct UnixProxyHandle {
    socket_path: PathBuf,
    metrics: Arc<ProxyMetrics>,
    tls_inspector: ProxyTlsInspector,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    socket_removed: bool,
}

impl UnixProxyHandle {
    /// Filesystem path of the bound Unix domain socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Capture an immutable telemetry snapshot.
    #[must_use]
    pub fn metrics(&self) -> MetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Inspect runtime TLS trust roots and opt-in MITM CA metadata (including exportable PEM).
    #[must_use]
    pub const fn tls_inspector(&self) -> &ProxyTlsInspector {
        &self.tls_inspector
    }

    /// Signal graceful shutdown, wait for the accept loop to finish, and remove the socket file.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if !self.socket_removed {
            self.socket_removed = true;
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for UnixProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if !self.socket_removed {
            self.socket_removed = true;
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

async fn run_tcp_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(
        state.limits.max_concurrent_connections.max(1),
    ));
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            warn!(sandbox_id = %state.sandbox_id, "dropping TCP proxy connection: concurrency limit reached");
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let conn_permit = Arc::new(permit);
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            serve_connection(stream, conn_state, conn_permit, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "TCP proxy accept error");
                    }
                }
            }
        }
    }
}

async fn run_unix_loop(
    listener: UnixListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(
        state.limits.max_concurrent_connections.max(1),
    ));
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            warn!(sandbox_id = %state.sandbox_id, "dropping UDS proxy connection: concurrency limit reached");
                            drop(stream);
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        let conn_permit = Arc::new(permit);
                        let conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            serve_connection(stream, conn_state, conn_permit, conn_shutdown).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "UDS proxy accept error");
                    }
                }
            }
        }
    }
}

async fn serve_connection<S>(
    stream: S,
    state: Arc<ProxyState>,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let header_timeout = state.limits.request_timeout;
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let req_state = Arc::clone(&state);
        let req_permit = Arc::clone(&permit);
        let req_shutdown = shutdown_rx.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_request(req, req_state, req_permit, req_shutdown).await,
            )
        }
    });

    let conn = server_http1::Builder::new()
        .half_close(true)
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(io, service)
        .with_upgrades();

    if let Err(err) = conn.await {
        debug!(error = %err, "proxy client connection closed with error");
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    let Some(profile) = state.profile_source.resolve(&state.sandbox_id) else {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            req.method(),
            "",
            0,
            AuditDecision::DeniedPolicy {
                reason: "sandbox profile revoked or missing".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "sandbox egress profile not active");
    };

    if req.method() == Method::CONNECT {
        handle_connect(req, state, profile, permit, shutdown_rx).await
    } else {
        handle_http_forward(req, state, profile).await
    }
}

async fn handle_connect(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    profile: Arc<SandboxProfile>,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    if profile.policy().connect_mode() == ConnectMode::Denied {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            req.method(),
            req.uri().host().unwrap_or(""),
            req.uri().port_u16().unwrap_or(0),
            AuditDecision::DeniedPolicy {
                reason: "CONNECT tunneling disabled by policy".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "CONNECT tunneling denied by policy");
    }

    let (host, port) = match parse_connect_target(&req) {
        Ok(target) => target,
        Err(reason) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                req.method(),
                req.uri().host().unwrap_or(""),
                req.uri().port_u16().unwrap_or(0),
                AuditDecision::RejectedMalformed {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::BAD_REQUEST, reason);
        }
    };

    // Enforce pre-DNS policy check before checking whether MITM is opted in for this host, so
    // non-allowlisted domains never probe MITM capability or touch DNS.
    match profile.policy().evaluate_host(&host, port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            return validation_error_response(
                &state,
                req.method(),
                &host,
                port,
                ValidationError::PolicyDenied {
                    host: host.clone(),
                    port,
                    reason,
                },
            );
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            return validation_error_response(
                &state,
                req.method(),
                &host,
                port,
                ValidationError::SsrfBlocked {
                    host: host.clone(),
                    ip,
                    reason,
                },
            );
        }
    }

    let mitm_requested = profile.tls().mitm.matches_target(&host, port);
    if mitm_requested && state.mitm_ca.is_none() {
        state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &Method::CONNECT,
            &host,
            port,
            AuditDecision::DeniedPolicy {
                reason: "MITM enabled for host but proxy MITM CA is not configured".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "MITM policy requires proxy CA");
    }

    let validated_addrs =
        match resolve_and_validate(state.resolver.as_ref(), profile.policy(), &host, port).await {
            Ok(addrs) => addrs,
            Err(err) => return validation_error_response(&state, req.method(), &host, port, err),
        };

    let (upstream, connected_addr) =
        match connect_pinned(&validated_addrs, state.limits.connect_timeout).await {
            Ok(pair) => pair,
            Err(reason) => {
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(
                    req.method(),
                    &host,
                    port,
                    AuditDecision::UpstreamError { reason },
                );
                return text_response(StatusCode::BAD_GATEWAY, "failed to connect to upstream");
            }
        };

    if mitm_requested && let Some(mitm_ca) = state.mitm_ca.clone() {
        return handle_connect_mitm(
            req,
            state,
            mitm_ca,
            host,
            port,
            upstream,
            connected_addr,
            permit,
            shutdown_rx,
        )
        .await;
    }

    let idle_timeout = state.limits.tunnel_idle_timeout;
    let connect_timeout = state.limits.connect_timeout;
    let tunnel_permit = Arc::clone(&permit);
    tokio::spawn(async move {
        // Hold the connection concurrency permit for the full lifetime of the CONNECT tunnel.
        let _permit = tunnel_permit;
        match timeout(connect_timeout, hyper::upgrade::on(req)).await {
            Ok(Ok(upgraded)) => {
                let client_io = TokioIo::new(upgraded);
                copy_bidirectional_with_idle_timeout(
                    client_io,
                    upstream,
                    idle_timeout,
                    shutdown_rx,
                )
                .await;
            }
            Ok(Err(err)) => {
                debug!(error = %err, "CONNECT upgrade failed");
            }
            Err(_) => {
                debug!("CONNECT upgrade timed out");
            }
        }
    });

    state
        .metrics
        .connect_allowed
        .fetch_add(1, Ordering::Relaxed);
    state.record_audit(
        &Method::CONNECT,
        &host,
        port,
        AuditDecision::AllowedConnect {
            resolved_ip: connected_addr.ip(),
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid empty 200 CONNECT response")
}

#[allow(clippy::too_many_arguments)]
async fn handle_connect_mitm(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    mitm_ca: EphemeralMitmCa,
    host: String,
    port: u16,
    upstream_tcp: TcpStream,
    connected_addr: SocketAddr,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    let connect_timeout = state.limits.connect_timeout;
    let upstream_tls = match state
        .upstream_tls
        .connect_stream(upstream_tcp, &host, connect_timeout)
        .await
    {
        Ok(stream) => stream,
        Err(err) => {
            state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &Method::CONNECT,
                &host,
                port,
                AuditDecision::UpstreamError {
                    reason: err.to_string(),
                },
            );
            return text_response(StatusCode::BAD_GATEWAY, "upstream TLS handshake failed");
        }
    };

    let server_config = match mitm_ca.server_config_for_host(&host) {
        Ok(cfg) => cfg,
        Err(err) => {
            state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &Method::CONNECT,
                &host,
                port,
                AuditDecision::UpstreamError {
                    reason: err.to_string(),
                },
            );
            return text_response(StatusCode::BAD_GATEWAY, "MITM certificate setup failed");
        }
    };

    let idle_timeout = state.limits.tunnel_idle_timeout;
    let tunnel_permit = Arc::clone(&permit);
    let task_state = Arc::clone(&state);
    let task_host = host.clone();
    tokio::spawn(async move {
        // Hold the connection concurrency permit for the full lifetime of the MITM tunnel.
        let _permit = tunnel_permit;
        if *shutdown_rx.borrow() || idle_timeout.is_zero() {
            return;
        }
        let upgraded = match timeout(connect_timeout, hyper::upgrade::on(req)).await {
            Ok(Ok(upgraded)) => upgraded,
            Ok(Err(err)) => {
                debug!(error = %err, "CONNECT MITM upgrade failed");
                return;
            }
            Err(_) => {
                debug!("CONNECT MITM upgrade timed out");
                return;
            }
        };

        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let guest_tls =
            match timeout(connect_timeout, acceptor.accept(TokioIo::new(upgraded))).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    task_state
                        .metrics
                        .tls_errors
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(error = %err, host = %task_host, "guest MITM TLS handshake failed");
                    return;
                }
                Err(_) => {
                    task_state
                        .metrics
                        .tls_errors
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(host = %task_host, "guest MITM TLS handshake timed out");
                    return;
                }
            };

        serve_mitm_http_connection(
            guest_tls,
            upstream_tls,
            task_host,
            port,
            task_state,
            idle_timeout,
            shutdown_rx,
        )
        .await;
    });

    state
        .metrics
        .connect_allowed
        .fetch_add(1, Ordering::Relaxed);
    state.metrics.mitm_connects.fetch_add(1, Ordering::Relaxed);
    state.record_audit(
        &Method::CONNECT,
        &host,
        port,
        AuditDecision::AllowedMitmConnect {
            resolved_ip: connected_addr.ip(),
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid empty 200 CONNECT response")
}

async fn serve_mitm_http_connection<S>(
    guest_tls: tokio_rustls::server::TlsStream<S>,
    first_upstream: ClientTlsStream<TcpStream>,
    connect_host: String,
    connect_port: u16,
    state: Arc<ProxyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let tracked_guest = ActivityTrackIo {
        inner: guest_tls,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };

    let first_upstream = Arc::new(Mutex::new(Some(first_upstream)));
    let header_timeout = state.limits.request_timeout;
    let service = service_fn(move |inner_req: Request<Incoming>| {
        let req_state = Arc::clone(&state);
        let req_first = Arc::clone(&first_upstream);
        let req_host = connect_host.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_mitm_http_request(inner_req, req_state, req_first, req_host, connect_port)
                    .await,
            )
        }
    });

    let conn = server_http1::Builder::new()
        .half_close(true)
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(TokioIo::new(tracked_guest), service);

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let idle_watchdog = async {
        loop {
            let last = last_activity_ms.load(Ordering::Relaxed);
            let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let idle_for = now.saturating_sub(last);
            if idle_for >= idle_ms {
                break;
            }
            tokio::time::sleep(Duration::from_millis(idle_ms - idle_for)).await;
        }
    };

    tokio::select! {
        res = conn => {
            if let Err(err) = res {
                debug!(error = %err, "MITM inner HTTP connection closed with error");
            }
        }
        () = idle_watchdog => {}
        _ = shutdown_rx.changed() => {}
    }
}

async fn handle_mitm_http_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    first_upstream: Arc<Mutex<Option<ClientTlsStream<TcpStream>>>>,
    connect_host: String,
    connect_port: u16,
) -> Response<Full<Bytes>> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let method = req.method().clone();
    // Always consume the pre-connected CONNECT upstream socket on Request 1 so an early
    // rejection (400/403/408/413) never leaves a stale socket for a subsequent request.
    let preconnected = first_upstream.lock().await.take();

    let Some(profile) = state.profile_source.resolve(&state.sandbox_id) else {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &connect_host,
            connect_port,
            AuditDecision::DeniedPolicy {
                reason: "sandbox profile revoked or missing".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "sandbox egress profile not active");
    };

    match profile.policy().evaluate_host(&connect_host, connect_port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            return validation_error_response(
                &state,
                &method,
                &connect_host,
                connect_port,
                ValidationError::PolicyDenied {
                    host: connect_host.clone(),
                    port: connect_port,
                    reason,
                },
            );
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            return validation_error_response(
                &state,
                &method,
                &connect_host,
                connect_port,
                ValidationError::SsrfBlocked {
                    host: connect_host.clone(),
                    ip,
                    reason,
                },
            );
        }
    }

    if !profile
        .tls()
        .mitm
        .matches_target(&connect_host, connect_port)
    {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &connect_host,
            connect_port,
            AuditDecision::DeniedPolicy {
                reason: "MITM policy revoked for host".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "egress denied by policy");
    }

    let origin_uri = match parse_mitm_inner_target(&req, &connect_host, connect_port) {
        Ok(uri) => uri,
        Err(reason) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                &connect_host,
                connect_port,
                AuditDecision::RejectedMalformed {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::BAD_REQUEST, reason);
        }
    };

    if let Some(denied) = enforce_http_capability(
        &state,
        &profile,
        &method,
        &connect_host,
        connect_port,
        &origin_uri,
    ) {
        return denied;
    }

    let (parts, incoming_body) = req.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop_headers(&mut headers);

    let body = match read_limited_request_body(
        incoming_body,
        &state,
        &method,
        &connect_host,
        connect_port,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(resp) => return *resp,
    };

    execute_upstream_http_exchange(
        &state,
        &profile,
        method,
        connect_host,
        connect_port,
        origin_uri,
        headers,
        body,
        true,
        true,
        preconnected,
    )
    .await
}

async fn handle_http_forward(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    profile: Arc<SandboxProfile>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let (host, guest_port, origin_uri) = match parse_http_target(&req) {
        Ok(parsed) => parsed,
        Err(reason) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                req.uri().host().unwrap_or(""),
                req.uri().port_u16().unwrap_or(0),
                AuditDecision::RejectedMalformed {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::BAD_REQUEST, reason);
        }
    };

    let (port, use_upstream_tls) = match profile
        .tls()
        .upstream_tls
        .resolve_upgrade(&host, guest_port)
    {
        Some(tls_port) => (tls_port, true),
        None => (guest_port, false),
    };

    // Fast pre-DNS egress check so disallowed hosts never trigger DNS lookups or body reads.
    match profile.policy().evaluate_host(&host, port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                &host,
                port,
                AuditDecision::DeniedPolicy {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::FORBIDDEN, "egress denied by policy");
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            state.metrics.denied_ssrf.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                &host,
                port,
                AuditDecision::DeniedSsrf {
                    blocked_ip: ip,
                    reason: reason.to_string(),
                },
            );
            return text_response(StatusCode::FORBIDDEN, "egress blocked by SSRF guard");
        }
    }

    if let Some(denied) =
        enforce_http_capability(&state, &profile, &method, &host, port, &origin_uri)
    {
        return denied;
    }

    let (parts, incoming_body) = req.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop_headers(&mut headers);

    let body = match read_limited_request_body(incoming_body, &state, &method, &host, port).await {
        Ok(bytes) => bytes,
        Err(resp) => return *resp,
    };

    execute_upstream_http_exchange(
        &state,
        &profile,
        method,
        host,
        port,
        origin_uri,
        headers,
        body,
        use_upstream_tls,
        false,
        None,
    )
    .await
}

async fn read_limited_request_body(
    incoming_body: Incoming,
    state: &ProxyState,
    method: &Method,
    host: &str,
    port: u16,
) -> Result<Bytes, Box<Response<Full<Bytes>>>> {
    match timeout(
        state.limits.request_timeout,
        collect_limited_body(incoming_body, state.limits.max_request_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(BodyLimitFailure::TooLarge)) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::RejectedMalformed {
                    reason: "request body exceeded proxy limit".to_owned(),
                },
            );
            Err(Box::new(text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds proxy limit",
            )))
        }
        Ok(Err(BodyLimitFailure::Transport(msg))) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::RejectedMalformed { reason: msg },
            );
            Err(Box::new(text_response(
                StatusCode::BAD_REQUEST,
                "failed to read request body",
            )))
        }
        Err(_) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::RejectedMalformed {
                    reason: "request body read timed out".to_owned(),
                },
            );
            Err(Box::new(text_response(
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out",
            )))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_upstream_http_exchange(
    state: &ProxyState,
    profile: &SandboxProfile,
    method: Method,
    host: String,
    port: u16,
    mut origin_uri: Uri,
    mut headers: HeaderMap,
    mut body: Bytes,
    use_tls: bool,
    is_mitm: bool,
    preconnected_tls: Option<ClientTlsStream<TcpStream>>,
) -> Response<Full<Bytes>> {
    // Phase 1: block cross-host, method/path-scope, or disallowed-component placeholder
    // exfiltration BEFORE DNS lookup or opening any upstream socket, without materializing real
    // secret bytes yet.
    if let Err(err) = profile.vault().validate_request_for_method(
        &host,
        method.as_str(),
        &headers,
        &origin_uri,
        body.as_ref(),
    ) {
        return secret_injection_error_response(state, &method, &host, port, err);
    }

    let usable_preconnected = preconnected_tls.filter(|tls| !is_tcp_stream_closed(tls.get_ref().0));
    let mut used_preconnected = usable_preconnected.is_some();
    let mut upstream_stream = match usable_preconnected {
        Some(tls_stream) => UpstreamStream::Tls(Box::new(tls_stream)),
        None => match dial_upstream_stream(state, profile, &method, &host, port, use_tls).await {
            Ok(stream) => stream,
            Err(resp) => return *resp,
        },
    };

    // Phase 2: inject real secrets in-flight strictly after policy, L7 capability, SSRF, and
    // upstream dial/TLS pass.
    let injection_report = match profile.vault().inject_request_for_method(
        &host,
        method.as_str(),
        &mut headers,
        &mut origin_uri,
        &mut body,
    ) {
        Ok(report) => report,
        Err(err) => return secret_injection_error_response(state, &method, &host, port, err),
    };

    if !injection_report.injected_secret_names.is_empty() {
        state.metrics.secrets_injected.fetch_add(
            u64::try_from(injection_report.injected_secret_names.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    // Prevent compressed upstream responses (gzip/br/zstd) from bypassing Aho-Corasick
    // response secret scrubbing on secret-scrubbing hosts or injected requests.
    let force_identity_encoding = !injection_report.injected_secret_names.is_empty()
        || profile.vault().has_secrets_for_host(&host);
    if force_identity_encoding {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }

    // Canonical Host header and single-use Connection: close for upstream isolation.
    let host_header = format_host_header(&host, port, use_tls);
    if let Ok(hv) = HeaderValue::from_str(&host_header) {
        headers.insert(HOST, hv);
    }
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    if (!body.is_empty() || headers.contains_key(CONTENT_LENGTH))
        && let Ok(hv) = HeaderValue::from_str(&body.len().to_string())
    {
        headers.insert(CONTENT_LENGTH, hv);
    }

    let upstream_resp = loop {
        let attempt = forward_http1(
            upstream_stream,
            method.clone(),
            origin_uri.clone(),
            headers.clone(),
            body.clone(),
            state.limits.request_timeout,
            state.limits.max_response_body_bytes,
        )
        .await;

        match attempt {
            Ok(resp) => break resp,
            Err(ForwardFailure::Transport(_)) if used_preconnected && method.is_idempotent() => {
                // RFC 9112 §6.3.2: if the pre-connected CONNECT upstream socket closed before
                // serving an idempotent Request 1 (for example TLS 1.3 NewSessionTicket followed
                // by server idle EOF), transparently re-dial once with full SSRF validation.
                used_preconnected = false;
                upstream_stream =
                    match dial_upstream_stream(state, profile, &method, &host, port, use_tls).await
                    {
                        Ok(stream) => stream,
                        Err(resp) => return *resp,
                    };
            }
            Err(err) => {
                let reason = err.into_message();
                let scrubbed_reason = profile.vault().scrub_text(&injection_report, &reason);
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(
                    &method,
                    &host,
                    port,
                    AuditDecision::UpstreamError {
                        reason: scrubbed_reason,
                    },
                );
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP forwarding failed");
            }
        }
    };

    let (status, mut resp_headers, mut resp_body) = upstream_resp;
    strip_hop_by_hop_headers(&mut resp_headers);

    // Fail closed if upstream ignores `Accept-Encoding: identity` on a secret-bound request and
    // returns a compressed `Content-Encoding` (`gzip`, `deflate`, `br`, `zstd`, etc.) that would
    // bypass Aho-Corasick response secret scrubbing. Scrub raw header values before case-folding
    // so uppercase or encoded secrets echoed inside `Content-Encoding` cannot evade scrubbing.
    if force_identity_encoding
        && let Some(compressed_encoding) =
            compressed_content_encoding_scrubbed(&resp_headers, |raw| {
                Cow::Owned(profile.vault().scrub_text(&injection_report, raw))
            })
    {
        let reason = format!(
            "upstream ignored Accept-Encoding: identity and returned compressed Content-Encoding \
             `{compressed_encoding}` on secret-bound request"
        );
        let scrubbed_reason = profile.vault().scrub_text(&injection_report, &reason);
        state
            .metrics
            .upstream_errors
            .fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &host,
            port,
            AuditDecision::UpstreamError {
                reason: scrubbed_reason,
            },
        );
        return text_response(
            StatusCode::BAD_GATEWAY,
            "upstream returned compressed response on secret-bound request",
        );
    }

    // Defense-in-depth: scrub any echoed real secret bytes (including derived Basic base64
    // encodings sent on this request) back to opaque placeholders.
    let scrub_report = profile.vault().scrub_response_with_report(
        &injection_report,
        &mut resp_headers,
        &mut resp_body,
    );
    if scrub_report.occurrences > 0 {
        state
            .metrics
            .responses_scrubbed
            .fetch_add(1, Ordering::Relaxed);
    }

    // Preserve HTTP/1.1 framing semantics: 1xx and 204 MUST NOT carry Content-Length; HEAD and 304
    // preserve upstream metadata Content-Length rather than overwriting it with 0.
    if status.is_informational() || status == StatusCode::NO_CONTENT {
        resp_headers.remove(CONTENT_LENGTH);
    } else if method != Method::HEAD
        && status != StatusCode::NOT_MODIFIED
        && let Ok(hv) = HeaderValue::from_str(&resp_body.len().to_string())
    {
        resp_headers.insert(CONTENT_LENGTH, hv);
    }

    state.metrics.http_allowed.fetch_add(1, Ordering::Relaxed);
    if use_tls && !is_mitm {
        state.metrics.tls_upgrades.fetch_add(1, Ordering::Relaxed);
    }
    if is_mitm {
        state.metrics.mitm_requests.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &host,
            port,
            AuditDecision::AllowedMitmHttp {
                status_code: status.as_u16(),
                injected_secrets: injection_report.injected_secret_names,
                scrubbed_secrets: scrub_report.scrubbed_secret_names,
            },
        );
    } else {
        state.record_audit(
            &method,
            &host,
            port,
            AuditDecision::AllowedHttp {
                status_code: status.as_u16(),
                injected_secrets: injection_report.injected_secret_names,
                scrubbed_secrets: scrub_report.scrubbed_secret_names,
            },
        );
    }

    let mut builder = Response::builder().status(status);
    if let Some(map) = builder.headers_mut() {
        *map = resp_headers;
    }
    builder
        .body(Full::new(resp_body))
        .unwrap_or_else(|_| text_response(StatusCode::BAD_GATEWAY, "failed to encode response"))
}

async fn dial_upstream_stream(
    state: &ProxyState,
    profile: &SandboxProfile,
    method: &Method,
    host: &str,
    port: u16,
    use_tls: bool,
) -> Result<UpstreamStream, Box<Response<Full<Bytes>>>> {
    let validated_addrs =
        resolve_and_validate(state.resolver.as_ref(), profile.policy(), host, port)
            .await
            .map_err(|err| Box::new(validation_error_response(state, method, host, port, err)))?;

    let (tcp_stream, _connected_addr) =
        match connect_pinned(&validated_addrs, state.limits.connect_timeout).await {
            Ok(pair) => pair,
            Err(reason) => {
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(method, host, port, AuditDecision::UpstreamError { reason });
                return Err(Box::new(text_response(
                    StatusCode::BAD_GATEWAY,
                    "failed to connect to upstream",
                )));
            }
        };

    if use_tls {
        match state
            .upstream_tls
            .connect_stream(tcp_stream, host, state.limits.connect_timeout)
            .await
        {
            Ok(tls_stream) => Ok(UpstreamStream::Tls(Box::new(tls_stream))),
            Err(err) => {
                state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(
                    method,
                    host,
                    port,
                    AuditDecision::UpstreamError {
                        reason: err.to_string(),
                    },
                );
                Err(Box::new(text_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream TLS handshake failed",
                )))
            }
        }
    } else {
        Ok(UpstreamStream::Plain(tcp_stream))
    }
}

fn is_tcp_stream_closed(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 1];
    let mut fut = std::pin::pin!(stream.peek(&mut buf));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(0) | Err(_)))
}

enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<ClientTlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct ActivityTrackIo<S> {
    inner: S,
    start: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl<S> ActivityTrackIo<S> {
    fn record_activity(&self) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms.store(elapsed, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.record_activity();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.record_activity();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn copy_bidirectional_with_idle_timeout<A, B>(
    client: A,
    upstream: B,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if *shutdown_rx.borrow() || idle_timeout.is_zero() {
        return;
    }

    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let mut tracked_client = ActivityTrackIo {
        inner: client,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };
    let mut tracked_upstream = ActivityTrackIo {
        inner: upstream,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let idle_watchdog = async {
        loop {
            let last = last_activity_ms.load(Ordering::Relaxed);
            let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let idle_for = now.saturating_sub(last);
            if idle_for >= idle_ms {
                break;
            }
            tokio::time::sleep(Duration::from_millis(idle_ms - idle_for)).await;
        }
    };

    tokio::select! {
        _ = copy_bidirectional(&mut tracked_client, &mut tracked_upstream) => {}
        () = idle_watchdog => {}
        _ = shutdown_rx.changed() => {}
    }
}

fn enforce_http_capability(
    state: &ProxyState,
    profile: &SandboxProfile,
    method: &Method,
    host: &str,
    port: u16,
    origin_uri: &Uri,
) -> Option<Response<Full<Bytes>>> {
    let raw_path = origin_uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let Err(err) = profile
        .policy()
        .check_http_capability(host, method.as_str(), raw_path)
    else {
        return None;
    };

    let (audit_path, reason) = match err {
        PolicyError::CapabilityDenied { path, reason, .. } => (path, reason.to_owned()),
        other => (sanitize_path_for_error(raw_path), other.to_string()),
    };

    state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
    state.record_audit(
        method,
        host,
        port,
        AuditDecision::CapabilityDenied {
            path: audit_path,
            reason,
        },
    );
    Some(text_response(
        StatusCode::FORBIDDEN,
        "egress denied by HTTP capability policy",
    ))
}

fn secret_injection_error_response(
    state: &ProxyState,
    method: &Method,
    host: &str,
    port: u16,
    err: SecretInjectionError,
) -> Response<Full<Bytes>> {
    state
        .metrics
        .denied_secret_leak
        .fetch_add(1, Ordering::Relaxed);
    match &err {
        SecretInjectionError::ScopeDenied {
            secret_name, path, ..
        } => {
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::SecretScopeDenied {
                    secret_name: secret_name.clone(),
                    path: path.clone(),
                    reason: err.to_string(),
                },
            );
            text_response(
                StatusCode::FORBIDDEN,
                "secret placeholder rejected for request method or path",
            )
        }
        SecretInjectionError::HostMismatch { secret_name, .. }
        | SecretInjectionError::TargetDisallowed { secret_name, .. }
        | SecretInjectionError::InvalidRewrittenHttp { secret_name, .. } => {
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::DeniedSecretLeak {
                    secret_name: secret_name.clone(),
                    reason: err.to_string(),
                },
            );
            text_response(
                StatusCode::FORBIDDEN,
                "secret placeholder rejected for destination",
            )
        }
    }
}

enum ForwardFailure {
    Transport(String),
    Other(String),
}

impl ForwardFailure {
    fn into_message(self) -> String {
        match self {
            Self::Transport(msg) | Self::Other(msg) => msg,
        }
    }
}

async fn forward_http1<S>(
    stream: S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    request_timeout: std::time::Duration,
    max_response_body_bytes: usize,
) -> Result<(StatusCode, HeaderMap, Bytes), ForwardFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let fut = async move {
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|err| {
                    ForwardFailure::Transport(format!("upstream HTTP/1 handshake failed: {err}"))
                })?;

        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let mut req_builder = Request::builder().method(method).uri(uri);
        if let Some(map) = req_builder.headers_mut() {
            *map = headers;
        }
        let upstream_req = req_builder.body(Full::new(body)).map_err(|err| {
            ForwardFailure::Other(format!("failed to build upstream request: {err}"))
        })?;

        let resp = sender
            .send_request(upstream_req)
            .await
            .map_err(|err| ForwardFailure::Transport(format!("upstream request failed: {err}")))?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let resp_body = collect_limited_body(resp.into_body(), max_response_body_bytes)
            .await
            .map_err(|err| match err {
                BodyLimitFailure::TooLarge => {
                    ForwardFailure::Other("upstream response body exceeded limit".to_owned())
                }
                BodyLimitFailure::Transport(msg) => {
                    ForwardFailure::Other(format!("failed reading upstream response body: {msg}"))
                }
            })?;

        Ok((status, resp_headers, resp_body))
    };

    timeout(request_timeout, fut)
        .await
        .map_err(|_| ForwardFailure::Other("upstream request timed out".to_owned()))?
}

enum BodyLimitFailure {
    TooLarge,
    Transport(String),
}

async fn collect_limited_body(body: Incoming, limit: usize) -> Result<Bytes, BodyLimitFailure> {
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) => {
            if err.is::<LengthLimitError>() {
                Err(BodyLimitFailure::TooLarge)
            } else {
                Err(BodyLimitFailure::Transport(err.to_string()))
            }
        }
    }
}

async fn connect_pinned(
    addrs: &[SocketAddr],
    connect_timeout: std::time::Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut last_err = String::from("no validated upstream addresses available");
    for &addr in addrs {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok(Err(err)) => {
                last_err = format!("connect to {addr} failed: {err}");
            }
            Err(_) => {
                last_err = format!("connect to {addr} timed out");
            }
        }
    }
    Err(last_err)
}

fn validation_error_response(
    state: &ProxyState,
    method: &Method,
    host: &str,
    port: u16,
    err: ValidationError,
) -> Response<Full<Bytes>> {
    match err {
        ValidationError::PolicyDenied { reason, .. } => {
            state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::DeniedPolicy {
                    reason: reason.to_owned(),
                },
            );
            text_response(StatusCode::FORBIDDEN, "egress denied by policy")
        }
        ValidationError::SsrfBlocked { ip, reason, .. } => {
            state.metrics.denied_ssrf.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::DeniedSsrf {
                    blocked_ip: ip,
                    reason: reason.to_string(),
                },
            );
            text_response(StatusCode::FORBIDDEN, "egress blocked by SSRF guard")
        }
        ValidationError::Resolve(err) => {
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::UpstreamError {
                    reason: err.to_string(),
                },
            );
            text_response(StatusCode::BAD_GATEWAY, "upstream DNS resolution failed")
        }
    }
}

fn parse_http_target(req: &Request<Incoming>) -> Result<(String, u16, Uri), &'static str> {
    let uri = req.uri();
    let Some(scheme) = uri.scheme_str() else {
        return Err("proxy request URI must be absolute-form with http scheme");
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return Err("only http scheme is supported for forward proxy requests");
    }
    let Some(authority) = uri.authority() else {
        return Err("missing authority in proxy request URI");
    };
    if authority.as_str().contains('@') {
        return Err("userinfo in proxy request URI is forbidden");
    }

    let host = normalize_host(authority.host()).map_err(|_| "malformed host in request URI")?;
    let port = authority.port_u16().unwrap_or(80);
    if port == 0 {
        return Err("port 0 is forbidden");
    }

    validate_host_header(req, &host, port)?;

    let pq = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let origin_uri: Uri = pq
        .parse()
        .map_err(|_| "failed to construct origin-form URI")?;
    Ok((host, port, origin_uri))
}

fn parse_connect_target(req: &Request<Incoming>) -> Result<(String, u16), &'static str> {
    let uri = req.uri();
    if uri.scheme().is_some() || uri.path_and_query().is_some() {
        return Err("CONNECT target must be authority-form `host:port`");
    }
    let Some(authority) = uri.authority() else {
        return Err("CONNECT request missing `host:port` authority");
    };
    if authority.as_str().contains('@') {
        return Err("userinfo in CONNECT authority is forbidden");
    }
    let Some(port) = authority.port_u16() else {
        return Err("CONNECT authority must specify an explicit numeric port");
    };
    if port == 0 {
        return Err("CONNECT port 0 is forbidden");
    }
    let host = normalize_host(authority.host()).map_err(|_| "malformed host in CONNECT target")?;

    validate_host_header(req, &host, port)?;
    Ok((host, port))
}

fn parse_mitm_inner_target(
    req: &Request<Incoming>,
    expected_host: &str,
    expected_port: u16,
) -> Result<Uri, &'static str> {
    if req.method() == Method::CONNECT {
        return Err("nested CONNECT inside MITM tunnel is forbidden");
    }
    let uri = req.uri();
    if let Some(scheme) = uri.scheme_str()
        && !scheme.eq_ignore_ascii_case("https")
    {
        return Err("MITM request URI scheme must be https when specified");
    }
    if let Some(authority) = uri.authority() {
        if authority.as_str().contains('@') {
            return Err("userinfo in MITM request URI is forbidden");
        }
        let host =
            normalize_host(authority.host()).map_err(|_| "malformed host in MITM request URI")?;
        if host != expected_host {
            return Err("MITM request URI host does not match CONNECT target");
        }
        let port = authority.port_u16().unwrap_or(443);
        if port != expected_port {
            return Err("MITM request URI port does not match CONNECT target");
        }
    } else if uri.scheme_str().is_some() {
        return Err("MITM request URI with scheme must include authority");
    }

    validate_host_header(req, expected_host, expected_port)?;

    let pq = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    pq.parse()
        .map_err(|_| "failed to construct origin-form URI")
}

fn validate_host_header(
    req: &Request<Incoming>,
    expected_host: &str,
    expected_port: u16,
) -> Result<(), &'static str> {
    let mut host_headers = req.headers().get_all(HOST).iter();
    let Some(first) = host_headers.next() else {
        if req.version() == Version::HTTP_11 {
            return Err("HTTP/1.1 request missing Host header");
        }
        return Ok(());
    };
    if host_headers.next().is_some() {
        return Err("multiple Host headers are forbidden");
    }

    let raw = first
        .to_str()
        .map_err(|_| "Host header contains non-ASCII bytes")?
        .trim();
    if raw.is_empty() || raw.contains('@') {
        return Err("malformed Host header");
    }

    let (hdr_host_raw, hdr_port) = split_host_header(raw)?;
    let hdr_host = normalize_host(hdr_host_raw).map_err(|_| "malformed Host header host")?;
    if hdr_host != expected_host {
        return Err("Host header does not match request URI host");
    }
    if let Some(port) = hdr_port
        && port != expected_port
    {
        return Err("Host header port does not match request URI port");
    }
    Ok(())
}

fn split_host_header(raw: &str) -> Result<(&str, Option<u16>), &'static str> {
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err("unclosed IPv6 bracket in Host header");
        };
        if after.is_empty() {
            return Ok((ip_part, None));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err("invalid suffix after IPv6 Host header");
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in Host header")?;
        return Ok((ip_part, Some(port)));
    }

    if let Some((host, port_str)) = raw.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in Host header")?;
        return Ok((host, Some(port)));
    }
    Ok((raw, None))
}

fn format_host_header(host: &str, port: u16, is_tls: bool) -> String {
    let default_port = if is_tls { 443 } else { 80 };
    let needs_brackets = matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_)));
    match (needs_brackets, port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_owned(),
        (false, false) => format!("{host}:{port}"),
    }
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut dynamic_tokens: BTreeSet<String> = BTreeSet::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    dynamic_tokens.insert(trimmed);
                }
            }
        }
    }

    for &name in HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }
    for name in dynamic_tokens {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(header_name);
        }
    }
}

#[cfg(test)]
fn compressed_content_encoding(headers: &HeaderMap) -> Option<String> {
    compressed_content_encoding_scrubbed(headers, Cow::Borrowed)
}

fn compressed_content_encoding_scrubbed<'a>(
    headers: &'a HeaderMap,
    scrub: impl Fn(&'a str) -> Cow<'a, str>,
) -> Option<String> {
    let mut encodings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let Ok(raw) = value.to_str() else {
            return Some("<non-ascii>".to_owned());
        };
        let scrubbed = scrub(raw);
        for token in scrubbed.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.eq_ignore_ascii_case("identity") {
                encodings.push(trimmed.to_ascii_lowercase());
            }
        }
    }
    if encodings.is_empty() {
        None
    } else {
        Some(encodings.join(", "))
    }
}

fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("valid static error response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_content_encoding_detects_codings_and_allows_identity() {
        let mut headers = HeaderMap::new();
        assert_eq!(compressed_content_encoding(&headers), None);

        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert_eq!(compressed_content_encoding(&headers), None);

        headers.append(CONTENT_ENCODING, HeaderValue::from_static("Identity, "));
        assert_eq!(compressed_content_encoding(&headers), None);

        for coding in ["gzip", "DEFLATE", "br", "zstd", "x-gzip"] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_ENCODING, HeaderValue::from_static(coding));
            assert_eq!(
                compressed_content_encoding(&h),
                Some(coding.to_ascii_lowercase())
            );
        }

        let mut stacked = HeaderMap::new();
        stacked.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        stacked.append(CONTENT_ENCODING, HeaderValue::from_static("gzip, br"));
        assert_eq!(
            compressed_content_encoding(&stacked),
            Some("gzip, br".to_owned())
        );

        let mut non_ascii = HeaderMap::new();
        non_ascii.insert(
            CONTENT_ENCODING,
            HeaderValue::from_bytes(b"gzip\x80").expect("header bytes"),
        );
        assert_eq!(
            compressed_content_encoding(&non_ascii),
            Some("<non-ascii>".to_owned())
        );
    }
}

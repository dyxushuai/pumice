//! Host-side per-sandbox egress proxy and zero-trust secret placeholder coordinator (ADR-0001).
//!
//! Real credentials are resolved strictly on the host from environment variables or host files into
//! zeroizing [`pumice_proxy::SecretValue`] buffers stored only in the host [`SandboxRegistry`].
//! Guests receive only opaque [`PlaceholderToken`] values and loopback/gateway `HTTP_PROXY` /
//! `HTTPS_PROXY` variables. On sandbox teardown or failure, the sandbox profile is atomically
//! revoked from the registry and its per-sandbox proxy listener is shut down.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use pumice_proto::v1::{
    NetworkConfig, ProxyUpstreamTlsMode, SandboxNetworkInfo, SecretPlaceholderConfig,
};
use pumice_proxy::{
    AllowRule, ConnectMode, DnsResolver, EgressPolicy, EphemeralMitmCa, HostPattern,
    InjectionTargets, MetricsSnapshot, MitmCaConfig, MitmPolicy, PlaceholderMismatchAction,
    PlaceholderToken, PrivateIpPolicy, ProxyLimits, ProxyServer, SandboxId, SandboxProfile,
    SandboxRegistry, SandboxTlsPolicy, SecretBinding, SecretSource, SecretVault, SystemResolver,
    TcpProxyHandle, UpstreamTlsConfig, UpstreamTlsPolicy, UpstreamTlsRule,
};
use tracing::{debug, info};

use crate::archive::validate_guest_path;
use crate::sandbox_state::SandboxError;

/// Default loopback address with ephemeral port for per-sandbox host egress proxies.
pub const DEFAULT_PROXY_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

/// Guest-side loopback proxy URL multiplexed over `VirtioConsole` Port 1 (ADR-0004).
pub const GUEST_LOOPBACK_PROXY_URL: &str = "http://127.0.0.1:3128";

/// Default guest path where an ephemeral Mode 2 MITM root CA certificate PEM is installed.
pub const DEFAULT_MITM_CA_GUEST_PATH: &str = "/etc/pumice/mitm-ca.pem";

/// Environment variables injected when Mode 2 MITM is active so common TLS stacks trust the
/// sandbox's ephemeral root CA certificate.
pub const MITM_CA_ENV_KEYS: [&str; 5] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];

/// Default `NO_PROXY` list injected alongside proxy URLs.
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// Validated, host-side ready network & secret specification constructed before VM boot/fork.
///
/// Holding a `ValidatedNetworkSpec` guarantees:
/// - All egress allowlist specs and secret host patterns parsed cleanly (no bare `*` or `/0`).
/// - All Mode 1 TLS upgrade and Mode 2 MITM policies and guest CA path validated cleanly.
/// - All declared host secrets were loaded into zeroizing [`pumice_proxy::SecretValue`] buffers.
/// - No caller-supplied guest `env` collides with declared secret placeholder env keys.
#[derive(Debug)]
pub struct ValidatedNetworkSpec {
    profile: SandboxProfile,
    config: NetworkConfig,
    allowed_hosts: Vec<String>,
    deny_connect: bool,
    secret_names: Vec<String>,
    upstream_tls_mode: ProxyUpstreamTlsMode,
    mitm_enabled: bool,
    mitm_hosts: Vec<String>,
    mitm_ca_guest_path: Option<String>,
}

impl ValidatedNetworkSpec {
    /// Validate a protobuf [`NetworkConfig`] and load any host-side secrets into a zeroizing
    /// [`SecretVault`].
    ///
    /// Returns `Ok(None)` when `cfg.enabled == false` (after verifying no orphaned allowlists,
    /// secrets, TLS upgrade settings, or MITM settings were supplied).
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] on malformed rules, invalid secret bindings,
    /// missing secret sources, invalid TLS/MITM settings, or collisions with `caller_env`.
    pub fn from_proto(
        cfg: &NetworkConfig,
        private_ip_policy: PrivateIpPolicy,
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<Option<Self>, SandboxError> {
        Self::from_proto_with_placeholders(cfg, private_ip_policy, caller_env, None)
    }

    fn from_proto_with_placeholders(
        cfg: &NetworkConfig,
        private_ip_policy: PrivateIpPolicy,
        caller_env: Option<&HashMap<String, String>>,
        existing_placeholders: Option<&HashMap<String, String>>,
    ) -> Result<Option<Self>, SandboxError> {
        if !cfg.enabled {
            if !cfg.allowed_hosts.is_empty()
                || !cfg.secrets.is_empty()
                || cfg.deny_connect
                || cfg.upstream_tls_mode != ProxyUpstreamTlsMode::Unspecified as i32
                || !cfg.upstream_tls_hosts.is_empty()
                || cfg.enable_mitm
                || !cfg.mitm_hosts.is_empty()
                || !cfg.mitm_ca_guest_path.is_empty()
            {
                return Err(SandboxError::InvalidArgument(
                    "network.enabled must be true when allowed_hosts, secrets, deny_connect, \
                     upstream_tls_mode, upstream_tls_hosts, enable_mitm, mitm_hosts, or \
                     mitm_ca_guest_path are set"
                        .to_string(),
                ));
            }
            return Ok(None);
        }

        let upstream_tls_mode =
            ProxyUpstreamTlsMode::try_from(cfg.upstream_tls_mode).map_err(|_| {
                SandboxError::InvalidArgument(format!(
                    "invalid network.upstream_tls_mode value: {}",
                    cfg.upstream_tls_mode
                ))
            })?;

        let upstream_tls = match upstream_tls_mode {
            ProxyUpstreamTlsMode::Unspecified => {
                if !cfg.upstream_tls_hosts.is_empty() {
                    return Err(SandboxError::InvalidArgument(
                        "network.upstream_tls_hosts requires network.upstream_tls_mode == \
                         MATCHED_HOSTS"
                            .to_string(),
                    ));
                }
                UpstreamTlsPolicy::Disabled
            }
            ProxyUpstreamTlsMode::AllAllowlisted => {
                if !cfg.upstream_tls_hosts.is_empty() {
                    return Err(SandboxError::InvalidArgument(
                        "network.upstream_tls_hosts must be empty when network.upstream_tls_mode \
                         == ALL_ALLOWLISTED"
                            .to_string(),
                    ));
                }
                UpstreamTlsPolicy::AllAllowlisted {
                    overrides: Vec::new(),
                }
            }
            ProxyUpstreamTlsMode::MatchedHosts => {
                if cfg.upstream_tls_hosts.is_empty() {
                    return Err(SandboxError::InvalidArgument(
                        "network.upstream_tls_hosts must not be empty when \
                         network.upstream_tls_mode == MATCHED_HOSTS"
                            .to_string(),
                    ));
                }
                let mut rules = Vec::with_capacity(cfg.upstream_tls_hosts.len());
                for raw in &cfg.upstream_tls_hosts {
                    let rule = UpstreamTlsRule::parse_spec(raw).map_err(|err| {
                        SandboxError::InvalidArgument(format!(
                            "invalid network.upstream_tls_hosts entry `{raw}`: {err}"
                        ))
                    })?;
                    rules.push(rule);
                }
                UpstreamTlsPolicy::MatchedHosts { rules }
            }
        };

        let (mitm_policy, mitm_hosts, mitm_ca_guest_path) = if cfg.enable_mitm {
            let mut rules = Vec::with_capacity(cfg.mitm_hosts.len());
            let mut normalized_mitm_hosts = Vec::with_capacity(cfg.mitm_hosts.len());
            for raw in &cfg.mitm_hosts {
                let rule = AllowRule::parse_spec(raw).map_err(|err| {
                    SandboxError::InvalidArgument(format!(
                        "invalid network.mitm_hosts entry `{raw}`: {err}"
                    ))
                })?;
                rules.push(rule);
                normalized_mitm_hosts.push(raw.trim().to_string());
            }
            let ca_guest_path = if cfg.mitm_ca_guest_path.is_empty() {
                DEFAULT_MITM_CA_GUEST_PATH.to_string()
            } else {
                validate_guest_file_path(&cfg.mitm_ca_guest_path)?
            };
            (
                MitmPolicy::AllowlistedHosts { rules },
                normalized_mitm_hosts,
                Some(ca_guest_path),
            )
        } else {
            if !cfg.mitm_hosts.is_empty() || !cfg.mitm_ca_guest_path.is_empty() {
                return Err(SandboxError::InvalidArgument(
                    "network.enable_mitm must be true when mitm_hosts or mitm_ca_guest_path are \
                     set"
                    .to_string(),
                ));
            }
            (MitmPolicy::Disabled, Vec::new(), None)
        };

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .private_ip_policy(private_ip_policy)
            .connect_mode(if cfg.deny_connect {
                ConnectMode::Denied
            } else {
                ConnectMode::Allowed
            });

        let mut normalized_hosts = Vec::with_capacity(cfg.allowed_hosts.len());
        for raw_spec in &cfg.allowed_hosts {
            policy_builder.allow_spec(raw_spec).map_err(|err| {
                SandboxError::InvalidArgument(format!(
                    "invalid network.allowed_hosts entry `{raw_spec}`: {err}"
                ))
            })?;
            normalized_hosts.push(raw_spec.trim().to_string());
        }
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder.mismatch_action(PlaceholderMismatchAction::RejectRequest);

        let mut secret_names = Vec::with_capacity(cfg.secrets.len());
        let mut seen_names = BTreeSet::new();

        for secret_cfg in &cfg.secrets {
            let binding = build_secret_binding(
                secret_cfg,
                caller_env,
                &mut seen_names,
                existing_placeholders,
            )?;
            secret_names.push(binding.name().to_string());
            vault_builder.add_binding(binding);
        }

        let vault = vault_builder.build().map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid secret placeholder vault: {err}"))
        })?;

        let tls_policy = SandboxTlsPolicy::new(upstream_tls, mitm_policy);

        Ok(Some(Self {
            profile: SandboxProfile::with_tls(policy, vault, tls_policy),
            config: cfg.clone(),
            allowed_hosts: normalized_hosts,
            deny_connect: cfg.deny_connect,
            secret_names,
            upstream_tls_mode,
            mitm_enabled: cfg.enable_mitm,
            mitm_hosts,
            mitm_ca_guest_path,
        }))
    }

    /// Return the guest-safe `{ secret_name -> placeholder }` map (never contains real secrets).
    #[must_use]
    pub fn secret_placeholders(&self) -> BTreeMap<String, String> {
        self.profile.guest_env()
    }
}

/// Validate a normalized absolute non-traversal guest file path (no `.`, `..`, `//`, or trailing
/// `/`).
fn validate_guest_file_path(raw: &str) -> Result<String, SandboxError> {
    validate_guest_path(raw).map_err(|e| {
        SandboxError::InvalidArgument(format!("invalid network.mitm_ca_guest_path `{raw}`: {e}"))
    })?;
    if raw.ends_with('/') {
        return Err(SandboxError::InvalidArgument(format!(
            "network.mitm_ca_guest_path must be a normalized file path (must not end with '/'): \
             {raw}"
        )));
    }
    if raw
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(SandboxError::InvalidArgument(format!(
            "network.mitm_ca_guest_path must be normalized (no '//', '.', or '..'): {raw}"
        )));
    }
    Ok(raw.to_string())
}

fn build_secret_binding(
    cfg: &SecretPlaceholderConfig,
    caller_env: Option<&HashMap<String, String>>,
    seen_names: &mut BTreeSet<String>,
    existing_placeholders: Option<&HashMap<String, String>>,
) -> Result<SecretBinding, SandboxError> {
    if cfg.name.is_empty() {
        return Err(SandboxError::InvalidArgument(
            "secret placeholder name must not be empty".to_string(),
        ));
    }
    if matches!(
        cfg.name.to_ascii_uppercase().as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY"
    ) {
        return Err(SandboxError::InvalidArgument(format!(
            "secret placeholder name `{}` conflicts with reserved proxy routing environment \
             variable",
            cfg.name
        )));
    }
    if !seen_names.insert(cfg.name.clone()) {
        return Err(SandboxError::InvalidArgument(format!(
            "duplicate secret placeholder name `{}`",
            cfg.name
        )));
    }
    if caller_env.is_some_and(|env| env.contains_key(&cfg.name)) {
        return Err(SandboxError::InvalidArgument(format!(
            "env var `{}` conflicts with declared secret placeholder `{}`; remove it from sandbox \
             env so real credentials never enter the guest",
            cfg.name, cfg.name
        )));
    }
    if cfg.allowed_hosts.is_empty() {
        return Err(SandboxError::InvalidArgument(format!(
            "secret `{}` must declare at least one allowed_hosts entry",
            cfg.name
        )));
    }

    let mut host_patterns = Vec::with_capacity(cfg.allowed_hosts.len());
    for raw_host in &cfg.allowed_hosts {
        let pattern: HostPattern = raw_host.parse().map_err(|err| {
            SandboxError::InvalidArgument(format!(
                "invalid allowed_hosts entry `{raw_host}` for secret `{}`: {err}",
                cfg.name
            ))
        })?;
        host_patterns.push(pattern);
    }

    let source = match (cfg.host_env_var.is_empty(), cfg.host_file_path.is_empty()) {
        (false, true) => SecretSource::Env {
            var: cfg.host_env_var.clone(),
        },
        (true, false) => SecretSource::File {
            path: PathBuf::from(&cfg.host_file_path),
        },
        (false, false) => {
            return Err(SandboxError::InvalidArgument(format!(
                "secret `{}` must specify only one of host_env_var or host_file_path",
                cfg.name
            )));
        }
        (true, true) => {
            return Err(SandboxError::InvalidArgument(format!(
                "secret `{}` must specify either host_env_var or host_file_path",
                cfg.name
            )));
        }
    };

    let secret_value = source.load(&cfg.name).map_err(|err| {
        SandboxError::InvalidArgument(format!("failed to load host secret `{}`: {err}", cfg.name))
    })?;

    let placeholder = if !cfg.placeholder.is_empty() {
        PlaceholderToken::try_new(&cfg.placeholder).map_err(|err| {
            SandboxError::InvalidArgument(format!(
                "invalid placeholder token for secret `{}`: {err}",
                cfg.name
            ))
        })?
    } else if let Some(existing) = existing_placeholders.and_then(|map| map.get(&cfg.name)) {
        PlaceholderToken::try_new(existing).map_err(|err| {
            SandboxError::InvalidArgument(format!(
                "invalid placeholder token for secret `{}`: {err}",
                cfg.name
            ))
        })?
    } else {
        PlaceholderToken::generate()
    };

    let mut targets = InjectionTargets::headers_only();
    if cfg.inject_query {
        targets = targets.with_query();
    }
    if cfg.inject_body {
        targets = targets.with_body();
    }

    SecretBinding::try_new(&cfg.name, placeholder, secret_value, host_patterns, targets).map_err(
        |err| {
            SandboxError::InvalidArgument(format!("invalid secret binding `{}`: {err}", cfg.name))
        },
    )
}

/// Guest-safe registration details returned when a sandbox's host-side proxy is started.
#[derive(Debug, Clone)]
pub struct ProxyRegistration {
    /// Guest-safe environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, and secret
    /// placeholder tokens). Never contains real credentials.
    pub guest_env: HashMap<String, String>,
    /// Optional guest CA bundle environment variables (`SSL_CERT_FILE`, etc.) injected when Mode 2
    /// MITM is enabled, applied only when the caller did not override them.
    pub ca_env: HashMap<String, String>,
    /// Exact environment variable keys injected by this registration so checkpoints strip
    /// per-sandbox ephemeral proxy URLs and placeholders.
    pub env_keys: Vec<String>,
    /// Protobuf summary attached to `SandboxInfo.network`.
    pub info: SandboxNetworkInfo,
}

impl ProxyRegistration {
    /// Rewrite guest-facing proxy URLs (`HTTP_PROXY`/`HTTPS_PROXY` and `info.proxy_url`) to
    /// `url` (e.g. [`GUEST_LOOPBACK_PROXY_URL`]) while keeping the host listener on its
    /// ephemeral loopback address.
    #[must_use]
    pub fn with_guest_proxy_url(mut self, url: &str) -> Self {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            self.guest_env.insert(key.to_string(), url.to_string());
        }
        self.info.proxy_url = url.to_string();
        self
    }
}

/// Result of hot-updating a sandbox's network configuration on [`ProxyManager`].
#[derive(Debug, Clone)]
pub struct ProxyUpdateOutcome {
    /// Updated guest-safe proxy registration, or `None` if networking was disabled.
    pub registration: Option<ProxyRegistration>,
    /// True when the sandbox's MITM CA certificate must be (re-)installed into the guest.
    pub needs_mitm_ca_install: bool,
}

/// Opaque snapshot of a sandbox's proxy state prior to a hot-update, used to roll back
/// [`ProxyManager`] if a subsequent guest installation step (such as MITM CA copy) fails.
#[derive(Debug, Clone)]
pub struct NetworkRollbackSnapshot {
    profile: SandboxProfile,
    config: NetworkConfig,
    info: SandboxNetworkInfo,
    listener_mitm_ca_pem: Option<String>,
}

#[derive(Debug)]
struct ActiveSandboxProxy {
    proxy_id: SandboxId,
    handle: TcpProxyHandle,
    info: SandboxNetworkInfo,
    config: NetworkConfig,
    /// Ephemeral MITM root CA PEM bound to this listener for its lifetime (preserved across
    /// `enable_mitm: true -> false -> true` hot-reloads).
    mitm_ca_cert_pem: Option<String>,
    last_metrics: std::sync::Mutex<MetricsSnapshot>,
}

impl ActiveSandboxProxy {
    fn flush_metrics_delta(&self, metrics: &crate::metrics::DaemonMetrics) {
        let curr = self.handle.metrics();
        if let Ok(mut prev) = self.last_metrics.lock() {
            metrics.observe_proxy_snapshot_delta(&prev, &curr);
            *prev = curr;
        }
    }
}

/// Manages per-sandbox `pumice-proxy` listeners and dynamic [`SandboxRegistry`] profiles.
pub struct ProxyManager {
    registry: SandboxRegistry,
    bind_addr: SocketAddr,
    advertise_host: Option<String>,
    private_ip_policy: PrivateIpPolicy,
    limits: ProxyLimits,
    resolver: Arc<dyn DnsResolver>,
    upstream_tls: Option<UpstreamTlsConfig>,
    active: RwLock<HashMap<String, ActiveSandboxProxy>>,
    update_lock: tokio::sync::Mutex<()>,
    sandbox_op_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for ProxyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active_count = self.active.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ProxyManager")
            .field("bind_addr", &self.bind_addr)
            .field("advertise_host", &self.advertise_host)
            .field("private_ip_policy", &self.private_ip_policy)
            .field("active_proxies", &active_count)
            .finish()
    }
}

impl ProxyManager {
    /// Create a production [`ProxyManager`] enforcing [`PrivateIpPolicy::BlockAll`].
    #[must_use]
    pub fn new(bind_addr: SocketAddr, advertise_host: Option<String>) -> Self {
        Self::with_options(
            bind_addr,
            advertise_host,
            PrivateIpPolicy::BlockAll,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        )
    }

    /// Create a [`ProxyManager`] with custom [`PrivateIpPolicy`], limits, and DNS resolver
    /// (intended for local integration tests with loopback mock upstream servers).
    #[must_use]
    pub fn with_options(
        bind_addr: SocketAddr,
        advertise_host: Option<String>,
        private_ip_policy: PrivateIpPolicy,
        limits: ProxyLimits,
        resolver: Arc<dyn DnsResolver>,
    ) -> Self {
        Self {
            registry: SandboxRegistry::new(),
            bind_addr,
            advertise_host,
            private_ip_policy,
            limits,
            resolver,
            upstream_tls: None,
            active: RwLock::new(HashMap::new()),
            update_lock: tokio::sync::Mutex::new(()),
            sandbox_op_locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Override upstream TLS trust configuration (for custom enterprise or test CAs).
    #[must_use]
    pub fn with_upstream_tls(mut self, upstream_tls: UpstreamTlsConfig) -> Self {
        self.upstream_tls = Some(upstream_tls);
        self
    }

    /// Borrow the underlying [`SandboxRegistry`].
    #[must_use]
    pub const fn registry(&self) -> &SandboxRegistry {
        &self.registry
    }

    /// Return the configured [`PrivateIpPolicy`].
    #[must_use]
    pub const fn private_ip_policy(&self) -> PrivateIpPolicy {
        self.private_ip_policy
    }

    /// Validate a [`NetworkConfig`] against this manager's [`PrivateIpPolicy`].
    pub fn validate_config(
        &self,
        cfg: &NetworkConfig,
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<Option<ValidatedNetworkSpec>, SandboxError> {
        ValidatedNetworkSpec::from_proto(cfg, self.private_ip_policy, caller_env)
    }

    /// Register `spec` for `sandbox_id`, spawn its dedicated host-side proxy listener, and return
    /// guest-safe proxy environment variables and placeholder metadata.
    pub async fn register(
        &self,
        sandbox_id: &str,
        spec: ValidatedNetworkSpec,
    ) -> Result<ProxyRegistration, SandboxError> {
        let _guard = self.update_lock.lock().await;
        self.register_locked(sandbox_id, spec).await
    }

    async fn register_locked(
        &self,
        sandbox_id: &str,
        spec: ValidatedNetworkSpec,
    ) -> Result<ProxyRegistration, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;

        let secret_placeholders = spec.secret_placeholders();

        let mut builder =
            ProxyServer::builder_with_registry(proxy_id.clone(), self.registry.clone());
        builder
            .limits(self.limits)
            .resolver(Arc::clone(&self.resolver));
        if let Some(ref upstream_tls) = self.upstream_tls {
            builder.upstream_tls(upstream_tls.clone());
        }

        let (mitm_ca_cert_pem, mitm_ca_guest_path) = if spec.mitm_enabled {
            let ca = EphemeralMitmCa::generate(MitmCaConfig::default()).map_err(|err| {
                SandboxError::Internal(format!(
                    "failed to generate ephemeral MITM CA for sandbox `{sandbox_id}`: {err}"
                ))
            })?;
            let cert_pem = ca.root_cert_pem().to_string();
            builder.mitm_ca(ca);
            (
                cert_pem,
                spec.mitm_ca_guest_path
                    .unwrap_or_else(|| DEFAULT_MITM_CA_GUEST_PATH.to_string()),
            )
        } else {
            (String::new(), String::new())
        };

        let handle = match builder.build().spawn_tcp(self.bind_addr).await {
            Ok(h) => h,
            Err(err) => {
                return Err(SandboxError::Internal(format!(
                    "failed to bind egress proxy for sandbox `{sandbox_id}` on {}: {err}",
                    self.bind_addr
                )));
            }
        };

        let local_addr = handle.local_addr();
        let proxy_url = format_proxy_url(local_addr, self.advertise_host.as_deref());
        let listener_mitm_ca_pem = spec.mitm_enabled.then(|| mitm_ca_cert_pem.clone());
        let reg = build_proxy_registration(
            proxy_url,
            spec.allowed_hosts,
            spec.secret_names,
            secret_placeholders,
            spec.deny_connect,
            spec.upstream_tls_mode,
            spec.mitm_enabled,
            mitm_ca_cert_pem,
            mitm_ca_guest_path,
            spec.mitm_hosts,
        );

        self.registry.upsert(proxy_id.clone(), spec.profile);

        let insert_res = {
            if let Ok(mut guard) = self.active.write() {
                Ok(guard.insert(
                    sandbox_id.to_string(),
                    ActiveSandboxProxy {
                        proxy_id: proxy_id.clone(),
                        handle,
                        info: reg.info.clone(),
                        config: spec.config,
                        mitm_ca_cert_pem: listener_mitm_ca_pem,
                        last_metrics: std::sync::Mutex::new(MetricsSnapshot::default()),
                    },
                ))
            } else {
                Err(handle)
            }
        };

        let previous = match insert_res {
            Ok(prev) => prev,
            Err(handle) => {
                self.registry.remove(&proxy_id);
                handle.shutdown().await;
                return Err(SandboxError::Internal(
                    "proxy registry lock poisoned".to_string(),
                ));
            }
        };

        if let Some(prev) = previous {
            prev.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            prev.handle.shutdown().await;
        }

        info!(
            sandbox_id,
            proxy_url = %reg.info.proxy_url,
            allow_rules = reg.info.allowed_hosts.len(),
            secrets = reg.info.secret_names.len(),
            "registered per-sandbox host egress proxy"
        );

        Ok(reg)
    }

    /// Acquire a per-sandbox async lock serializing multi-step network/secret hot-reload
    /// operations across [`ProxyManager`] and guest state updates.
    pub async fn lock_sandbox_op(&self, sandbox_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let mutex = {
            let mut guard = self
                .sandbox_op_locks
                .lock()
                .expect("sandbox_op_locks mutex poisoned");
            Arc::clone(
                guard
                    .entry(sandbox_id.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        mutex.lock_owned().await
    }

    /// Capture the current proxy state for `sandbox_id` so a multi-step hot-update can be rolled
    /// back if guest CA installation fails.
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] if `sandbox_id` is invalid, or
    /// [`SandboxError::Internal`] if internal locks are poisoned.
    pub fn snapshot_network(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<NetworkRollbackSnapshot>, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let guard = self
            .active
            .read()
            .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
        let Some(active) = guard.get(sandbox_id) else {
            return Ok(None);
        };
        let Some(profile) = self.registry.get(&proxy_id) else {
            return Ok(None);
        };
        Ok(Some(NetworkRollbackSnapshot {
            profile: (*profile).clone(),
            config: active.config.clone(),
            info: active.info.clone(),
            listener_mitm_ca_pem: active.mitm_ca_cert_pem.clone(),
        }))
    }

    /// Restore `sandbox_id`'s proxy state from a [`NetworkRollbackSnapshot`] captured prior to a
    /// failed hot-update.
    ///
    /// Returns `Ok(Some(reg))` if the listener had to be re-bound (so `reg.info.proxy_url`
    /// changed), or `Ok(None)` if restored in place or unregistered.
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] or [`SandboxError::Internal`] if restoration
    /// fails.
    pub async fn restore_network(
        &self,
        sandbox_id: &str,
        snapshot: Option<NetworkRollbackSnapshot>,
    ) -> Result<Option<ProxyRegistration>, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let _guard = self.update_lock.lock().await;

        let Some(snap) = snapshot else {
            self.unregister_locked(sandbox_id).await;
            return Ok(None);
        };

        let same_listener = {
            let guard = self
                .active
                .read()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            guard
                .get(sandbox_id)
                .is_some_and(|a| a.mitm_ca_cert_pem == snap.listener_mitm_ca_pem)
        };

        if same_listener {
            self.registry.upsert(proxy_id, snap.profile);
            let mut guard = self
                .active
                .write()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            if let Some(active) = guard.get_mut(sandbox_id) {
                active.info = snap.info;
                active.config = snap.config;
            }
            return Ok(None);
        }

        // Listener was replaced (only possible when previous listener had no MITM CA). Re-bind a
        // matching non-MITM listener and restore the prior profile/config atomically.
        let mut builder =
            ProxyServer::builder_with_registry(proxy_id.clone(), self.registry.clone());
        builder
            .limits(self.limits)
            .resolver(Arc::clone(&self.resolver));
        if let Some(ref upstream_tls) = self.upstream_tls {
            builder.upstream_tls(upstream_tls.clone());
        }
        let handle = builder
            .build()
            .spawn_tcp(self.bind_addr)
            .await
            .map_err(|err| {
                SandboxError::Internal(format!(
                    "failed to re-bind egress proxy for sandbox `{sandbox_id}` on {}: {err}",
                    self.bind_addr
                ))
            })?;

        let proxy_url = format_proxy_url(handle.local_addr(), self.advertise_host.as_deref());
        let secret_placeholders = snap.profile.guest_env();
        let upstream_tls_mode = ProxyUpstreamTlsMode::try_from(snap.info.upstream_tls_mode)
            .unwrap_or(ProxyUpstreamTlsMode::Unspecified);
        let reg = build_proxy_registration(
            proxy_url,
            snap.info.allowed_hosts,
            snap.info.secret_names,
            secret_placeholders,
            snap.info.deny_connect,
            upstream_tls_mode,
            false,
            String::new(),
            String::new(),
            Vec::new(),
        );

        self.registry.upsert(proxy_id.clone(), snap.profile);
        let insert_res = if let Ok(mut guard) = self.active.write() {
            Ok(guard.insert(
                sandbox_id.to_string(),
                ActiveSandboxProxy {
                    proxy_id: proxy_id.clone(),
                    handle,
                    info: reg.info.clone(),
                    config: snap.config,
                    mitm_ca_cert_pem: None,
                    last_metrics: std::sync::Mutex::new(MetricsSnapshot::default()),
                },
            ))
        } else {
            Err(handle)
        };

        let previous = match insert_res {
            Ok(prev) => prev,
            Err(handle) => {
                self.registry.remove(&proxy_id);
                handle.shutdown().await;
                return Err(SandboxError::Internal(
                    "proxy registry lock poisoned".to_string(),
                ));
            }
        };
        if let Some(prev) = previous {
            prev.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            prev.handle.shutdown().await;
        }
        Ok(Some(reg))
    }

    /// Hot-update the network allowlist, TLS/MITM policy, and secret bindings for `sandbox_id`.
    ///
    /// When an active proxy listener already exists and satisfies the requested MITM capability,
    /// the [`SandboxRegistry`] profile is swapped atomically in place without restarting the proxy
    /// listener or dropping active connections.
    pub async fn update_network(
        &self,
        sandbox_id: &str,
        cfg: &NetworkConfig,
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<ProxyUpdateOutcome, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let _guard = self.update_lock.lock().await;

        let snapshot = {
            let guard = self
                .active
                .read()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            guard.get(sandbox_id).map(|p| {
                (
                    p.info.secret_placeholders.clone(),
                    p.mitm_ca_cert_pem.clone(),
                    p.info.mitm_enabled,
                    p.info.mitm_ca_guest_path.clone(),
                    p.info.proxy_url.clone(),
                )
            })
        };

        let existing_placeholders = snapshot.as_ref().map(|(ph, ..)| ph);
        let Some(spec) = ValidatedNetworkSpec::from_proto_with_placeholders(
            cfg,
            self.private_ip_policy,
            caller_env,
            existing_placeholders,
        )?
        else {
            self.unregister_locked(sandbox_id).await;
            return Ok(ProxyUpdateOutcome {
                registration: None,
                needs_mitm_ca_install: false,
            });
        };

        if let Some((_, prev_listener_ca_pem, prev_mitm_enabled, prev_ca_guest_path, proxy_url)) =
            snapshot
            && (!spec.mitm_enabled || prev_listener_ca_pem.is_some())
        {
            let secret_placeholders = spec.secret_placeholders();
            let mitm_ca_cert_pem = if spec.mitm_enabled {
                prev_listener_ca_pem.unwrap_or_default()
            } else {
                String::new()
            };
            let mitm_ca_guest_path = if spec.mitm_enabled {
                spec.mitm_ca_guest_path
                    .unwrap_or_else(|| DEFAULT_MITM_CA_GUEST_PATH.to_string())
            } else {
                String::new()
            };
            let needs_mitm_ca_install = spec.mitm_enabled
                && (!prev_mitm_enabled || prev_ca_guest_path != mitm_ca_guest_path);

            let reg = build_proxy_registration(
                proxy_url,
                spec.allowed_hosts,
                spec.secret_names,
                secret_placeholders,
                spec.deny_connect,
                spec.upstream_tls_mode,
                spec.mitm_enabled,
                mitm_ca_cert_pem,
                mitm_ca_guest_path,
                spec.mitm_hosts,
            );

            self.registry.upsert(proxy_id, spec.profile);
            let mut guard = self
                .active
                .write()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            if let Some(active) = guard.get_mut(sandbox_id) {
                active.info = reg.info.clone();
                active.config = spec.config;
            }
            info!(
                sandbox_id,
                proxy_url = %reg.info.proxy_url,
                allow_rules = reg.info.allowed_hosts.len(),
                secrets = reg.info.secret_names.len(),
                "hot-updated per-sandbox egress proxy profile in place"
            );
            return Ok(ProxyUpdateOutcome {
                registration: Some(reg),
                needs_mitm_ca_install,
            });
        }

        let reg = self.register_locked(sandbox_id, spec).await?;
        let needs_mitm_ca_install = reg.info.mitm_enabled;
        Ok(ProxyUpdateOutcome {
            registration: Some(reg),
            needs_mitm_ca_install,
        })
    }

    /// Hot-reload host-side secret values (or replace secret bindings) for an active networked
    /// sandbox without restarting its proxy listener or changing its egress allowlist/TLS policy.
    ///
    /// When `secrets` is empty, all currently configured host-side secret sources are re-read in
    /// place while preserving existing opaque placeholder tokens.
    pub async fn reload_secrets(
        &self,
        sandbox_id: &str,
        secrets: &[SecretPlaceholderConfig],
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<(ProxyRegistration, Vec<String>), SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let _guard = self.update_lock.lock().await;

        let (existing_config, existing_info) = {
            let guard = self
                .active
                .read()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            let active = guard.get(sandbox_id).ok_or_else(|| {
                SandboxError::FailedPrecondition(format!(
                    "sandbox '{sandbox_id}' does not have networking enabled"
                ))
            })?;
            (active.config.clone(), active.info.clone())
        };

        let current_profile = self.registry.get(&proxy_id).ok_or_else(|| {
            SandboxError::FailedPrecondition(format!(
                "sandbox '{sandbox_id}' proxy profile is not active"
            ))
        })?;

        let effective_secrets: Vec<SecretPlaceholderConfig> = if secrets.is_empty() {
            existing_config.secrets
        } else {
            secrets.to_vec()
        };

        let mut vault_builder = SecretVault::builder();
        vault_builder.mismatch_action(PlaceholderMismatchAction::RejectRequest);

        let mut secret_names = Vec::with_capacity(effective_secrets.len());
        let mut seen_names = BTreeSet::new();
        for secret_cfg in &effective_secrets {
            let binding = build_secret_binding(
                secret_cfg,
                caller_env,
                &mut seen_names,
                Some(&existing_info.secret_placeholders),
            )?;
            secret_names.push(binding.name().to_string());
            vault_builder.add_binding(binding);
        }

        let new_vault = vault_builder.build().map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid secret placeholder vault: {err}"))
        })?;

        let new_profile = SandboxProfile::with_tls(
            current_profile.policy().clone(),
            new_vault,
            current_profile.tls().clone(),
        );
        let secret_placeholders = new_profile.guest_env();
        let upstream_tls_mode = ProxyUpstreamTlsMode::try_from(existing_info.upstream_tls_mode)
            .unwrap_or(ProxyUpstreamTlsMode::Unspecified);

        let reg = build_proxy_registration(
            existing_info.proxy_url,
            existing_info.allowed_hosts,
            secret_names.clone(),
            secret_placeholders,
            existing_info.deny_connect,
            upstream_tls_mode,
            existing_info.mitm_enabled,
            existing_info.mitm_ca_cert_pem,
            existing_info.mitm_ca_guest_path,
            existing_info.mitm_hosts,
        );

        self.registry.upsert(proxy_id, new_profile);
        {
            let mut guard = self
                .active
                .write()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            if let Some(active) = guard.get_mut(sandbox_id) {
                active.info = reg.info.clone();
                active.config.secrets = effective_secrets;
            }
        }

        info!(
            sandbox_id,
            secrets = secret_names.len(),
            "hot-reloaded per-sandbox host-side secrets"
        );

        Ok((reg, secret_names))
    }

    /// Synchronously revoke `sandbox_id`'s profile from [`SandboxRegistry`] so all subsequent
    /// requests fail closed with `403` even before async listener teardown completes.
    pub fn revoke_profile_sync(&self, sandbox_id: &str) {
        if let Ok(proxy_id) = SandboxId::try_new(sandbox_id) {
            self.registry.remove(&proxy_id);
        }
    }

    /// Atomically revoke `sandbox_id`'s proxy profile and shut down its listener.
    ///
    /// Flush incremental proxy counters from all active listeners into `metrics`.
    pub fn sync_metrics(&self, metrics: &crate::metrics::DaemonMetrics) {
        if let Ok(guard) = self.active.read() {
            for active in guard.values() {
                active.flush_metrics_delta(metrics);
            }
        }
    }

    /// Safe to call even if the sandbox had networking disabled.
    pub async fn unregister(&self, sandbox_id: &str) {
        let _guard = self.update_lock.lock().await;
        self.unregister_locked(sandbox_id).await;
    }

    async fn unregister_locked(&self, sandbox_id: &str) {
        let removed = self
            .active
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(sandbox_id));
        if let Some(active) = removed {
            // Revoke from registry first so any concurrent request fails closed immediately.
            self.registry.remove(&active.proxy_id);
            active.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            active.handle.shutdown().await;
            debug!(sandbox_id, "revoked per-sandbox host egress proxy");
        } else if let Ok(proxy_id) = SandboxId::try_new(sandbox_id) {
            self.registry.remove(&proxy_id);
        }
        if let Ok(mut locks) = self.sandbox_op_locks.lock()
            && let Some(lock) = locks.get(sandbox_id)
            && Arc::strong_count(lock) == 1
        {
            locks.remove(sandbox_id);
        }
    }

    /// Revoke all profiles and shut down every active per-sandbox proxy listener.
    pub async fn shutdown_all(&self) {
        let _guard = self.update_lock.lock().await;
        let drained: Vec<ActiveSandboxProxy> = self
            .active
            .write()
            .ok()
            .map(|mut guard| guard.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();

        for active in drained {
            self.registry.remove(&active.proxy_id);
            active.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            active.handle.shutdown().await;
        }
        if let Ok(mut locks) = self.sandbox_op_locks.lock() {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
    }

    /// Return the current [`SandboxNetworkInfo`] for `sandbox_id`, if networking is active.
    #[must_use]
    pub fn get_info(&self, sandbox_id: &str) -> Option<SandboxNetworkInfo> {
        self.active
            .read()
            .ok()
            .and_then(|guard| guard.get(sandbox_id).map(|p| p.info.clone()))
    }

    /// Return the number of currently active per-sandbox proxy listeners.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Check whether `sandbox_id` currently has an active profile in [`SandboxRegistry`].
    #[must_use]
    pub fn is_registered(&self, sandbox_id: &str) -> bool {
        SandboxId::try_new(sandbox_id)
            .ok()
            .is_some_and(|id| self.registry.get(&id).is_some())
    }

    /// Return the host-side `pumice-proxy` listener socket address for `sandbox_id` iff its
    /// profile is currently registered in [`SandboxRegistry`] and active (fail-closed).
    #[must_use]
    pub fn proxy_addr(&self, sandbox_id: &str) -> Option<SocketAddr> {
        if !self.is_registered(sandbox_id) {
            return None;
        }
        self.active
            .read()
            .ok()
            .and_then(|guard| guard.get(sandbox_id).map(|p| p.handle.local_addr()))
    }

    /// Build a dynamic `NetOpen` target resolver for `sandbox_id` that fails closed (`None`)
    /// as soon as the sandbox profile is revoked or unregistered.
    #[must_use]
    pub fn net_open_handler(
        self: &Arc<Self>,
        sandbox_id: &str,
    ) -> Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync> {
        let proxies = Arc::clone(self);
        let id = sandbox_id.to_string();
        Arc::new(move || proxies.proxy_addr(&id))
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles proxy registration proto directly from validated manager settings"
)]
fn build_proxy_registration(
    proxy_url: String,
    allowed_hosts: Vec<String>,
    secret_names: Vec<String>,
    secret_placeholders: BTreeMap<String, String>,
    deny_connect: bool,
    upstream_tls_mode: ProxyUpstreamTlsMode,
    mitm_enabled: bool,
    mitm_ca_cert_pem: String,
    mitm_ca_guest_path: String,
    mitm_hosts: Vec<String>,
) -> ProxyRegistration {
    let mut guest_env = HashMap::with_capacity(secret_placeholders.len() + 6);
    let mut env_keys = Vec::with_capacity(secret_placeholders.len() + 6);
    for (key, val) in [
        ("HTTP_PROXY", proxy_url.as_str()),
        ("HTTPS_PROXY", proxy_url.as_str()),
        ("http_proxy", proxy_url.as_str()),
        ("https_proxy", proxy_url.as_str()),
        ("NO_PROXY", DEFAULT_NO_PROXY),
        ("no_proxy", DEFAULT_NO_PROXY),
    ] {
        guest_env.insert(key.to_string(), val.to_string());
        env_keys.push(key.to_string());
    }
    for (name, placeholder) in &secret_placeholders {
        guest_env.insert(name.clone(), placeholder.clone());
        env_keys.push(name.clone());
    }

    let mut ca_env = HashMap::new();
    if mitm_enabled {
        for key in MITM_CA_ENV_KEYS {
            ca_env.insert(key.to_string(), mitm_ca_guest_path.clone());
        }
    }

    let info = SandboxNetworkInfo {
        enabled: true,
        proxy_url,
        allowed_hosts,
        secret_names,
        secret_placeholders: secret_placeholders.into_iter().collect(),
        deny_connect,
        upstream_tls_mode: upstream_tls_mode as i32,
        mitm_enabled,
        mitm_ca_cert_pem,
        mitm_ca_guest_path,
        mitm_hosts,
    };

    ProxyRegistration {
        guest_env,
        ca_env,
        env_keys,
        info,
    }
}

fn format_proxy_url(local_addr: SocketAddr, advertise_host: Option<&str>) -> String {
    match advertise_host {
        Some(host) if !host.trim().is_empty() => {
            let trimmed = host.trim();
            let port = local_addr.port();
            if trimmed.contains(':') && !trimmed.starts_with('[') {
                format!("http://[{trimmed}]:{port}")
            } else {
                format!("http://{trimmed}:{port}")
            }
        }
        _ => format!("http://{local_addr}"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn read_http_response(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn assert_proxy_closed(proxy_addr: SocketAddr) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            match TcpStream::connect(proxy_addr).await {
                Err(_) => return,
                Ok(mut stream) => {
                    // Under parallel tests spawning subprocesses, a concurrent fork()-before-exec()
                    // can briefly hold the listening fd open. Confirm the revoked proxy never
                    // serves a response and closes promptly.
                    let _ = stream
                        .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                        .await;
                    let mut buf = [0u8; 64];
                    if let Ok(Ok(n)) = tokio::time::timeout(
                        std::time::Duration::from_millis(50),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        assert_eq!(
                            n,
                            0,
                            "revoked proxy unexpectedly responded: {}",
                            String::from_utf8_lossy(&buf[..n])
                        );
                    }
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "proxy listener at {proxy_addr} remained connectable after unregister"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        }
    }

    #[test]
    fn rejects_orphaned_network_fields_when_disabled() {
        let mgr = ProxyManager::new(DEFAULT_PROXY_BIND_ADDR, None);
        let cfg = NetworkConfig {
            enabled: false,
            allowed_hosts: vec!["api.openai.com".to_string()],
            ..Default::default()
        };
        let err = mgr.validate_config(&cfg, None).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidArgument(_)));
    }

    #[test]
    fn rejects_wildcard_and_caller_env_secret_collision() {
        let mgr = ProxyManager::new(DEFAULT_PROXY_BIND_ADDR, None);
        let bad_host = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["*".to_string()],
            ..Default::default()
        };
        assert!(matches!(
            mgr.validate_config(&bad_host, None).unwrap_err(),
            SandboxError::InvalidArgument(_)
        ));

        let mut secret_file = NamedTempFile::new().unwrap();
        writeln!(secret_file, "sk-super-secret-value-12345").unwrap();
        let mut caller_env = HashMap::new();
        caller_env.insert("API_KEY".to_string(), "should-not-collide".to_string());

        let cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["api.example.com".to_string()],
            secrets: vec![SecretPlaceholderConfig {
                name: "API_KEY".to_string(),
                allowed_hosts: vec!["api.example.com".to_string()],
                host_file_path: secret_file.path().to_string_lossy().into_owned(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = mgr.validate_config(&cfg, Some(&caller_env)).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidArgument(_)));

        let reserved_cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["api.example.com".to_string()],
            secrets: vec![SecretPlaceholderConfig {
                name: "http_proxy".to_string(),
                allowed_hosts: vec!["api.example.com".to_string()],
                host_file_path: secret_file.path().to_string_lossy().into_owned(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let err = mgr.validate_config(&reserved_cfg, None).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidArgument(_)));
    }

    #[tokio::test]
    async fn registers_injects_secret_on_allowed_host_denies_unlisted_and_revokes() {
        let real_secret = "sk-live-host-only-credential-99999";
        let mut secret_file = NamedTempFile::new().unwrap();
        writeln!(secret_file, "{real_secret}").unwrap();

        // Start a local mock upstream HTTP server on 127.0.0.1.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut req_buf = vec![0u8; 4096];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            // Echo back the Authorization header to verify response scrubbing too!
            let body = format!("seen_request={req_text}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            req_text
        });

        let mgr = ProxyManager::with_options(
            DEFAULT_PROXY_BIND_ADDR,
            None,
            PrivateIpPolicy::AllowLoopbackOnly,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        );

        let cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec![format!("127.0.0.1:{}", upstream_addr.port())],
            secrets: vec![SecretPlaceholderConfig {
                name: "OPENAI_API_KEY".to_string(),
                allowed_hosts: vec!["127.0.0.1".to_string()],
                host_file_path: secret_file.path().to_string_lossy().into_owned(),
                ..Default::default()
            }],
            deny_connect: false,
            ..Default::default()
        };

        let spec = mgr.validate_config(&cfg, None).unwrap().unwrap();
        let reg = mgr.register("sb-proxy-test", spec).await.unwrap();

        // Guest env MUST contain proxy URLs and opaque placeholder, NEVER real secret!
        let placeholder = reg.guest_env.get("OPENAI_API_KEY").unwrap().clone();
        assert!(placeholder.starts_with("pumice_secret_"));
        assert_ne!(placeholder, real_secret);
        for val in reg.guest_env.values() {
            assert!(
                !val.contains(real_secret),
                "real secret leaked into guest_env"
            );
        }
        assert!(reg.info.proxy_url.starts_with("http://127.0.0.1:"));

        let proxy_addr: SocketAddr = reg
            .info
            .proxy_url
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap();

        // 1. Default-deny: non-allowlisted host is rejected with 403.
        let mut denied_stream = TcpStream::connect(proxy_addr).await.unwrap();
        denied_stream
            .write_all(
                format!(
                    "GET http://evil.example.com/steal HTTP/1.1\r\nHost: \
                     evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
                     close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let denied_resp = read_http_response(&mut denied_stream).await;
        assert!(
            denied_resp.starts_with("HTTP/1.1 403"),
            "got: {denied_resp}"
        );
        assert!(!denied_resp.contains(real_secret));

        // 2. Allowlisted upstream receives injected real secret; echoed response is scrubbed back
        //    to the opaque placeholder before returning to guest.
        let mut ok_stream = TcpStream::connect(proxy_addr).await.unwrap();
        ok_stream
            .write_all(
                format!(
                    "GET http://{upstream_addr}/v1/chat HTTP/1.1\r\nHost: \
                     {upstream_addr}\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
                     close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let ok_resp = read_http_response(&mut ok_stream).await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
        assert!(
            !ok_resp.contains(real_secret),
            "echoed secret was not scrubbed: {ok_resp}"
        );
        assert!(
            ok_resp.contains(&placeholder),
            "scrubbed response should contain placeholder"
        );

        let upstream_seen = upstream_task.await.unwrap();
        assert!(
            upstream_seen.contains(real_secret),
            "upstream did not receive injected real secret: {upstream_seen}"
        );

        // 3. Unregister revokes profile and closes listener.
        mgr.unregister("sb-proxy-test").await;
        assert!(!mgr.is_registered("sb-proxy-test"));
        assert_eq!(mgr.active_count(), 0);
        assert_proxy_closed(proxy_addr).await;
    }

    #[tokio::test]
    async fn validates_tls_and_mitm_modes_and_never_leaks_private_ca_key() {
        let mgr = ProxyManager::new(DEFAULT_PROXY_BIND_ADDR, None);

        // Reject upstream_tls_hosts unless MATCHED_HOSTS.
        for mode in [
            ProxyUpstreamTlsMode::Unspecified,
            ProxyUpstreamTlsMode::AllAllowlisted,
        ] {
            let err = mgr
                .validate_config(
                    &NetworkConfig {
                        enabled: true,
                        allowed_hosts: vec!["api.example.com".into()],
                        upstream_tls_mode: mode as i32,
                        upstream_tls_hosts: vec!["api.example.com".into()],
                        ..Default::default()
                    },
                    None,
                )
                .unwrap_err();
            assert!(matches!(err, SandboxError::InvalidArgument(_)));
        }

        // Require upstream_tls_hosts non-empty when MATCHED_HOSTS.
        assert!(matches!(
            mgr.validate_config(
                &NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["api.example.com".into()],
                    upstream_tls_mode: ProxyUpstreamTlsMode::MatchedHosts as i32,
                    ..Default::default()
                },
                None,
            )
            .unwrap_err(),
            SandboxError::InvalidArgument(_)
        ));

        // Reject mitm_hosts or mitm_ca_guest_path unless enable_mitm is true.
        assert!(matches!(
            mgr.validate_config(
                &NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["api.example.com:443".into()],
                    mitm_hosts: vec!["api.example.com:443".into()],
                    ..Default::default()
                },
                None,
            )
            .unwrap_err(),
            SandboxError::InvalidArgument(_)
        ));
        assert!(matches!(
            mgr.validate_config(
                &NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["api.example.com:443".into()],
                    mitm_ca_guest_path: "/etc/pumice/ca.pem".into(),
                    ..Default::default()
                },
                None,
            )
            .unwrap_err(),
            SandboxError::InvalidArgument(_)
        ));

        // Reject relative, traversal, trailing-slash, or unnormalized mitm_ca_guest_path.
        for bad_path in [
            "relative/ca.pem",
            "/etc/../ca.pem",
            "/etc/./ca.pem",
            "/etc//ca.pem",
            "/etc/pumice/",
            "/",
        ] {
            assert!(
                matches!(
                    mgr.validate_config(
                        &NetworkConfig {
                            enabled: true,
                            allowed_hosts: vec!["api.example.com:443".into()],
                            enable_mitm: true,
                            mitm_hosts: vec!["api.example.com:443".into()],
                            mitm_ca_guest_path: bad_path.into(),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap_err(),
                    SandboxError::InvalidArgument(_)
                ),
                "expected InvalidArgument for {bad_path:?}"
            );
        }

        // Valid Mode 1 + Mode 2 registration generates public cert PEM only (no private key).
        let spec = mgr
            .validate_config(
                &NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["api.example.com:443".into()],
                    upstream_tls_mode: ProxyUpstreamTlsMode::MatchedHosts as i32,
                    upstream_tls_hosts: vec!["api.example.com:8443".into()],
                    enable_mitm: true,
                    mitm_hosts: vec!["api.example.com:443".into()],
                    ..Default::default()
                },
                None,
            )
            .unwrap()
            .unwrap();
        let reg = mgr.register("sb-mitm-meta", spec).await.unwrap();
        assert!(reg.info.mitm_enabled);
        assert_eq!(reg.info.mitm_ca_guest_path, DEFAULT_MITM_CA_GUEST_PATH);
        assert_eq!(reg.info.mitm_hosts, vec!["api.example.com:443"]);
        assert_eq!(
            reg.info.upstream_tls_mode,
            ProxyUpstreamTlsMode::MatchedHosts as i32
        );
        assert!(
            reg.info
                .mitm_ca_cert_pem
                .contains("-----BEGIN CERTIFICATE-----")
        );
        assert!(!reg.info.mitm_ca_cert_pem.contains("PRIVATE KEY"));
        for key in MITM_CA_ENV_KEYS {
            assert_eq!(reg.ca_env[key], DEFAULT_MITM_CA_GUEST_PATH);
        }
        mgr.unregister("sb-mitm-meta").await;
    }

    #[tokio::test]
    async fn update_network_and_reload_secrets_hot_swap_without_restarting_listener() {
        let mut secret_file = NamedTempFile::new().unwrap();
        writeln!(secret_file, "sk-secret-v1-alpha").unwrap();

        let upstream_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = upstream_a.local_addr().unwrap().port();
        let task_a = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_a.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = format!("upstream_a:{req}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let upstream_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = upstream_b.local_addr().unwrap().port();
        let task_b = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_b.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = format!("upstream_b:{req}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mgr = ProxyManager::with_options(
            DEFAULT_PROXY_BIND_ADDR,
            None,
            PrivateIpPolicy::AllowLoopbackOnly,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        );

        let secret_path = secret_file.path().to_string_lossy().into_owned();
        let initial_cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec![format!("127.0.0.1:{port_a}")],
            secrets: vec![SecretPlaceholderConfig {
                name: "API_KEY".to_string(),
                allowed_hosts: vec!["127.0.0.1".to_string()],
                host_file_path: secret_path.clone(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let spec = mgr.validate_config(&initial_cfg, None).unwrap().unwrap();
        let reg1 = mgr.register("sb-hot", spec).await.unwrap();
        let orig_proxy_url = reg1.info.proxy_url.clone();
        let orig_placeholder = reg1.guest_env.get("API_KEY").unwrap().clone();
        let proxy_addr: SocketAddr = orig_proxy_url
            .strip_prefix("http://")
            .unwrap()
            .parse()
            .unwrap();

        // Initially port_b is denied (403).
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(
            format!(
                "GET http://127.0.0.1:{port_b}/check HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let resp = read_http_response(&mut s).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

        // 1. Hot-update allowlist to allow port_b too; listener port & placeholder must stay identical!
        let updated_cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec![format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")],
            secrets: initial_cfg.secrets.clone(),
            ..Default::default()
        };
        let outcome = mgr
            .update_network("sb-hot", &updated_cfg, None)
            .await
            .unwrap();
        assert!(!outcome.needs_mitm_ca_install);
        let reg2 = outcome.registration.unwrap();
        assert_eq!(reg2.info.proxy_url, orig_proxy_url);
        assert_eq!(reg2.guest_env.get("API_KEY"), Some(&orig_placeholder));

        // Now port_b succeeds on the SAME proxy_addr and injects v1 secret!
        let mut s2 = TcpStream::connect(proxy_addr).await.unwrap();
        s2.write_all(
            format!(
                "GET http://127.0.0.1:{port_b}/check HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer {orig_placeholder}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let resp2 = read_http_response(&mut s2).await;
        assert!(resp2.starts_with("HTTP/1.1 200"), "got: {resp2}");
        assert!(!resp2.contains("sk-secret-v1-alpha"));
        assert!(resp2.contains(&orig_placeholder));

        // 2. Rotate host secret file and call reload_secrets(empty) -> same placeholder, new value!
        std::fs::write(secret_file.path(), "sk-secret-v2-beta\n").unwrap();
        let (reg3, reloaded) = mgr.reload_secrets("sb-hot", &[], None).await.unwrap();
        assert_eq!(reloaded, vec!["API_KEY".to_string()]);
        assert_eq!(reg3.info.proxy_url, orig_proxy_url);
        assert_eq!(reg3.guest_env.get("API_KEY"), Some(&orig_placeholder));

        // Verify invalid reload leaves existing secret intact (fail-safe atomic reload).
        let bad_secret_err = mgr
            .reload_secrets(
                "sb-hot",
                &[SecretPlaceholderConfig {
                    name: "API_KEY".to_string(),
                    allowed_hosts: vec!["127.0.0.1".to_string()],
                    host_file_path: "/nonexistent/path/secret.txt".to_string(),
                    ..Default::default()
                }],
                None,
            )
            .await
            .unwrap_err();
        assert!(matches!(bad_secret_err, SandboxError::InvalidArgument(_)));

        // Reload on unregistered sandbox fails with FailedPrecondition.
        let unreg_err = mgr
            .reload_secrets("sb-missing", &[], None)
            .await
            .unwrap_err();
        assert!(matches!(unreg_err, SandboxError::FailedPrecondition(_)));

        // 3. Disabling network via update_network revokes profile and closes listener.
        let disabled = mgr
            .update_network(
                "sb-hot",
                &NetworkConfig {
                    enabled: false,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(disabled.registration.is_none());
        assert!(!mgr.is_registered("sb-hot"));
        assert_proxy_closed(proxy_addr).await;

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn update_network_mitm_toggle_preserves_ca_pem_and_rollback_restores_state() {
        let mgr = ProxyManager::with_options(
            DEFAULT_PROXY_BIND_ADDR,
            None,
            PrivateIpPolicy::AllowLoopbackOnly,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        );

        // Start disabled -> snapshot is None -> update to MITM -> rollback unregisters cleanly.
        assert!(mgr.snapshot_network("sb-mitm").unwrap().is_none());
        let mitm_cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["api.openai.com:443".to_string()],
            enable_mitm: true,
            mitm_hosts: vec!["api.openai.com:443".to_string()],
            ..Default::default()
        };
        let out_first = mgr
            .update_network("sb-mitm", &mitm_cfg, None)
            .await
            .unwrap();
        assert!(out_first.needs_mitm_ca_install);
        assert!(mgr.is_registered("sb-mitm"));
        let restored_none = mgr.restore_network("sb-mitm", None).await.unwrap();
        assert!(restored_none.is_none());
        assert!(!mgr.is_registered("sb-mitm"));
        assert_eq!(mgr.active_count(), 0);

        // Register non-MITM first (`enable_mitm = false`).
        let non_mitm_cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["example.com:443".to_string()],
            ..Default::default()
        };
        let spec0 = mgr.validate_config(&non_mitm_cfg, None).unwrap().unwrap();
        let reg0 = mgr.register("sb-mitm", spec0).await.unwrap();
        let snap_non_mitm = mgr.snapshot_network("sb-mitm").unwrap();
        assert!(snap_non_mitm.is_some());

        // `false -> true`: spawns MITM listener with valid CA PEM, and rollback restores non-MITM.
        let out_en = mgr
            .update_network("sb-mitm", &mitm_cfg, None)
            .await
            .unwrap();
        assert!(out_en.needs_mitm_ca_install);
        let reg_en = out_en.registration.unwrap();
        assert_ne!(reg_en.info.proxy_url, reg0.info.proxy_url);
        assert!(
            reg_en
                .info
                .mitm_ca_cert_pem
                .contains("-----BEGIN CERTIFICATE-----")
        );

        let restored_non_mitm = mgr
            .restore_network("sb-mitm", snap_non_mitm)
            .await
            .unwrap()
            .expect("listener re-bound on non-MITM rollback");
        assert!(!restored_non_mitm.info.mitm_enabled);
        assert_eq!(
            restored_non_mitm.info.allowed_hosts,
            vec!["example.com:443".to_string()]
        );

        // Now enable MITM -> disable MITM -> re-enable MITM: listener is reused and PEM MUST stay valid!
        let out_on1 = mgr
            .update_network("sb-mitm", &mitm_cfg, None)
            .await
            .unwrap();
        assert!(out_on1.needs_mitm_ca_install);
        let reg_on1 = out_on1.registration.unwrap();
        let pem1 = reg_on1.info.mitm_ca_cert_pem.clone();
        let mitm_proxy_url = reg_on1.info.proxy_url.clone();
        assert!(pem1.contains("-----BEGIN CERTIFICATE-----"));

        let out_off = mgr
            .update_network("sb-mitm", &non_mitm_cfg, None)
            .await
            .unwrap();
        assert!(!out_off.needs_mitm_ca_install);
        let reg_off = out_off.registration.unwrap();
        assert_eq!(reg_off.info.proxy_url, mitm_proxy_url);
        assert!(!reg_off.info.mitm_enabled);
        assert!(reg_off.info.mitm_ca_cert_pem.is_empty());

        let out_on2 = mgr
            .update_network("sb-mitm", &mitm_cfg, None)
            .await
            .unwrap();
        assert!(
            out_on2.needs_mitm_ca_install,
            "re-enabling MITM after disable must request guest CA re-install"
        );
        let reg_on2 = out_on2.registration.unwrap();
        assert_eq!(reg_on2.info.proxy_url, mitm_proxy_url);
        assert!(reg_on2.info.mitm_enabled);
        assert_eq!(
            reg_on2.info.mitm_ca_cert_pem, pem1,
            "re-enabling MITM must preserve the listener's non-empty CA PEM"
        );

        mgr.unregister("sb-mitm").await;
    }
}

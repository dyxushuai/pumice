//! Configuration types and JSON policy/secret loader for `pumice-proxy`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::ProxyError;
use crate::policy::{ConnectMode, EgressPolicy, HostPattern, PrivateIpPolicy};
use crate::sandbox::{SandboxId, SandboxProfile};
use crate::secret::{
    InjectionTargets, PlaceholderMismatchAction, PlaceholderToken, SecretBinding, SecretValue,
    SecretVault,
};

/// Default maximum buffered HTTP request body size (16 MiB).
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum buffered HTTP response body size (16 MiB).
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default TCP connect timeout to upstream hosts.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default end-to-end HTTP request/response timeout to upstream hosts.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default idle timeout for HTTPS `CONNECT` tunnels.
pub const DEFAULT_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default maximum number of concurrent client connections per proxy listener.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Resource bounds and timeouts protecting the host proxy against slowloris or memory exhaustion
/// from a compromised guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyLimits {
    /// Maximum allowed HTTP request body size in bytes.
    pub max_request_body_bytes: usize,
    /// Maximum allowed HTTP response body size in bytes.
    pub max_response_body_bytes: usize,
    /// Timeout for dialing upstream TCP sockets.
    pub connect_timeout: Duration,
    /// Timeout for upstream HTTP request/response completion.
    pub request_timeout: Duration,
    /// Idle timeout for a `CONNECT` tunnel before teardown (resets on bidirectional traffic).
    pub tunnel_idle_timeout: Duration,
    /// Maximum concurrent accepted guest connections.
    pub max_concurrent_connections: usize,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_response_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            tunnel_idle_timeout: DEFAULT_TUNNEL_IDLE_TIMEOUT,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        }
    }
}

/// Source for loading a host-side secret value without embedding raw credentials in config files.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretSource {
    /// Read the secret value from a host environment variable.
    Env {
        /// Host environment variable name.
        var: String,
    },
    /// Read the secret value from a host file (trailing `\r`/`\n` trimmed).
    File {
        /// Host filesystem path.
        path: PathBuf,
    },
    /// Inline literal value (intended for ephemeral tests or programmatic callers).
    Literal {
        /// Raw credential string.
        value: String,
    },
}

impl Drop for SecretSource {
    fn drop(&mut self) {
        if let Self::Literal { value } = self {
            value.zeroize();
        }
    }
}

impl std::fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Env { var } => f.debug_struct("Env").field("var", var).finish(),
            Self::File { path } => f.debug_struct("File").field("path", path).finish(),
            Self::Literal { .. } => f
                .debug_struct("Literal")
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

impl SecretSource {
    /// Resolve the secret source into a zeroizing [`SecretValue`].
    ///
    /// # Errors
    /// Returns [`ProxyError::Config`] or [`ProxyError::Secret`] if the env var or file cannot be
    /// read or the resulting secret is invalid.
    pub fn load(&self, secret_name: &str) -> Result<SecretValue, ProxyError> {
        let raw = match self {
            Self::Env { var } => std::env::var(var).map_err(|_| {
                ProxyError::Config(format!(
                    "secret `{secret_name}` references missing host env var `{var}`"
                ))
            })?,
            Self::File { path } => {
                let mut contents = fs::read_to_string(path).map_err(|err| {
                    ProxyError::Config(format!(
                        "secret `{secret_name}` failed to read file `{}`: {err}",
                        path.display()
                    ))
                })?;
                while contents.ends_with(['\r', '\n']) {
                    contents.pop();
                }
                contents
            }
            Self::Literal { value } => value.clone(),
        };
        Ok(SecretValue::try_new(secret_name, raw)?)
    }
}

/// JSON-serializable declaration of a single secret binding.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    /// Logical secret name (e.g. `OPENAI_API_KEY`).
    pub name: String,
    /// Optional explicit placeholder token; auto-generated if omitted.
    #[serde(default)]
    pub placeholder: Option<PlaceholderToken>,
    /// Where to load the real secret value on the host.
    pub source: SecretSource,
    /// Host patterns where this secret may be injected (must be non-empty).
    pub allowed_hosts: Vec<HostPattern>,
    /// Request components where injection is permitted (defaults to headers only).
    #[serde(default)]
    pub targets: InjectionTargets,
}

/// JSON-serializable configuration file for standalone `pumice-proxy` execution.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyFileConfig {
    /// Optional sandbox ID label for audit events (defaults to `"default"`).
    #[serde(default)]
    pub sandbox_id: Option<String>,
    /// Allowlisted outbound host/CIDR/port specs (empty = strict default-deny).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Private/loopback/metadata IP policy (defaults to `block_all`).
    #[serde(default)]
    pub private_ip_policy: PrivateIpPolicy,
    /// Whether HTTP `CONNECT` tunneling is allowed (defaults to `allowed`).
    #[serde(default)]
    pub connect_mode: ConnectMode,
    /// Action on placeholder host/target mismatch (defaults to `reject_request`).
    #[serde(default)]
    pub mismatch_action: PlaceholderMismatchAction,
    /// Host-side secret bindings.
    #[serde(default)]
    pub secrets: Vec<SecretSpec>,
}

impl ProxyFileConfig {
    /// Load and parse a [`ProxyFileConfig`] from a JSON file path.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if reading or parsing the file fails.
    pub fn from_json_file(path: &Path) -> Result<Self, ProxyError> {
        let mut raw = fs::read_to_string(path).map_err(|err| {
            ProxyError::Config(format!(
                "failed to read proxy config `{}`: {err}",
                path.display()
            ))
        })?;
        let parsed = serde_json::from_str(&raw).map_err(|err| {
            ProxyError::Config(format!(
                "failed to parse proxy config `{}`: {err}",
                path.display()
            ))
        });
        raw.zeroize();
        parsed
    }

    /// Materialize this declarative configuration into a [`SandboxId`] and [`SandboxProfile`].
    ///
    /// # Errors
    /// Returns [`ProxyError`] if any allowlist spec, sandbox ID, or secret source is invalid.
    pub fn into_profile(self) -> Result<(SandboxId, SandboxProfile), ProxyError> {
        let sandbox_id =
            SandboxId::try_new(self.sandbox_id.unwrap_or_else(|| "default".to_owned()))?;

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_specs(&self.allowed_hosts)?
            .private_ip_policy(self.private_ip_policy)
            .connect_mode(self.connect_mode);
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder.mismatch_action(self.mismatch_action);
        for spec in self.secrets {
            let placeholder = spec.placeholder.unwrap_or_else(PlaceholderToken::generate);
            let value = spec.source.load(&spec.name)?;
            let binding = SecretBinding::try_new(
                spec.name,
                placeholder,
                value,
                spec.allowed_hosts,
                spec.targets,
            )?;
            vault_builder.add_binding(binding);
        }
        let vault = vault_builder.build()?;

        Ok((sandbox_id, SandboxProfile::new(policy, vault)))
    }
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn loads_json_config_with_file_secret_source() {
        let secret_file = NamedTempFile::new().expect("temp secret file");
        fs::write(secret_file.path(), "sk-from-file-12345\n").expect("write secret");

        let config_json = serde_json::json!({
            "sandbox_id": "sb-01",
            "allowed_hosts": ["api.openai.com:443", "*.github.com"],
            "private_ip_policy": "block_all",
            "secrets": [
                {
                    "name": "OPENAI_API_KEY",
                    "source": {
                        "kind": "file",
                        "path": secret_file.path()
                    },
                    "allowed_hosts": ["api.openai.com"]
                }
            ]
        });

        let config_file = NamedTempFile::new().expect("temp config file");
        fs::write(config_file.path(), config_json.to_string()).expect("write config");

        let cfg = ProxyFileConfig::from_json_file(config_file.path()).expect("load config");
        let (sandbox_id, profile) = cfg.into_profile().expect("build profile");
        assert_eq!(sandbox_id.as_str(), "sb-01");
        assert_eq!(profile.policy().rules().len(), 2);
        assert_eq!(profile.vault().len(), 1);
        let env = profile.guest_env();
        let placeholder = env.get("OPENAI_API_KEY").expect("placeholder exists");
        assert!(placeholder.starts_with("pumice_secret_"));
        assert!(!placeholder.contains("sk-from-file"));
    }
}

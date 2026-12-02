//! Declarative project-level configuration (`pumice.toml`).

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::{PersistentDiskConfig, SecretPlaceholderConfig};
use serde::{Deserialize, Serialize};

use crate::profile::validate_profile_name;

/// Canonical project configuration filename discovered upward from the working directory.
pub const PROJECT_CONFIG_FILENAME: &str = "pumice.toml";
/// Supported schema version for `pumice.toml`.
pub const PROJECT_CONFIG_VERSION: u32 = 1;

const fn default_version() -> u32 {
    PROJECT_CONFIG_VERSION
}

/// Top-level `pumice.toml` v1 schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Schema version (`1`).
    #[serde(default = "default_version")]
    pub version: u32,
    /// Default runtime/image/checkpoint parameters for `sandbox create` and `sandbox fork`.
    #[serde(default)]
    pub runtime: RuntimeProjectConfig,
    /// Default remote gateway profile for `pumice mcp`.
    #[serde(default)]
    pub remote: RemoteProjectConfig,
    /// Default host-side CAS workspace attachment.
    #[serde(default)]
    pub workspace: WorkspaceProjectConfig,
    /// Optional persistent CoW disk attachment.
    #[serde(default)]
    pub disk: Option<DiskProjectConfig>,
    /// Optional ephemeral CoW clone from an immutable `0o444` cache base (mutually exclusive with `[disk]`).
    #[serde(default)]
    pub cache: Option<CacheProjectConfig>,
    /// Default-deny outbound egress proxy policy.
    #[serde(default)]
    pub network: NetworkProjectConfig,
    /// Optional fleet warmup baseline specification inside `[warm]`.
    #[serde(default)]
    pub warm: Option<WarmProjectConfig>,
    /// Zero-trust host-side secret placeholder bindings (never inline secret literals).
    #[serde(default)]
    pub secrets: Vec<SecretProjectConfig>,
}

/// Declarative fleet `WarmSpec` and `CacheKey` refresh settings inside `[warm]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmProjectConfig {
    pub oci_image_digest: String,
    pub setup_script: Option<String>,
    pub setup_script_file: Option<PathBuf>,
    pub arch: Option<String>,
    pub vcpus: Option<u32>,
    pub mem_mib: Option<u64>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub cache_key: Option<String>,
    pub cache_mount_path: Option<String>,
    pub cache_size_mib: Option<u64>,
    pub cache_refresh_script: Option<String>,
    pub cache_refresh_script_file: Option<PathBuf>,
}

/// Runtime settings inside `[runtime]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProjectConfig {
    pub image: Option<String>,
    pub checkpoint: Option<String>,
    pub vcpus: Option<u32>,
    pub mem_mib: Option<u32>,
    pub boot_timeout_ms: Option<u64>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Remote gateway settings inside `[remote]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteProjectConfig {
    pub profile: Option<String>,
}

/// Host CAS workspace settings inside `[workspace]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceProjectConfig {
    pub dir: Option<PathBuf>,
    pub branch: Option<String>,
    pub mount_path: Option<String>,
    pub git: Option<bool>,
}

/// Persistent CoW disk settings inside `[disk]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskProjectConfig {
    pub id: String,
    pub mount_path: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// Anti-poisoning immutable cache base settings inside `[cache]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheProjectConfig {
    pub key: String,
    pub mount_path: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

/// Upstream HTTP->HTTPS upgrade policy inside `[network]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamTlsModeConfig {
    None,
    All,
    Matched,
}

/// Default-deny egress proxy policy inside `[network]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProjectConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub deny_connect: bool,
    pub upstream_tls_mode: Option<UpstreamTlsModeConfig>,
    #[serde(default)]
    pub upstream_tls_hosts: Vec<String>,
    #[serde(default)]
    pub enable_mitm: bool,
    #[serde(default)]
    pub mitm_hosts: Vec<String>,
    pub mitm_ca_guest_path: Option<String>,
}

/// Zero-trust secret placeholder binding inside `[[secrets]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretProjectConfig {
    pub name: String,
    pub host_env_var: Option<String>,
    pub host_file: Option<PathBuf>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub placeholder: Option<String>,
    #[serde(default)]
    pub inject_query: bool,
    #[serde(default)]
    pub inject_body: bool,
}

/// Loaded `pumice.toml` paired with its canonical path and parent root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedProjectConfig {
    pub path: PathBuf,
    pub root_dir: PathBuf,
    pub config: ProjectConfig,
}

impl ProjectConfig {
    /// Parse and validate a `pumice.toml` string.
    pub fn parse_str(raw: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(raw).context("failed to parse pumice.toml")?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all structural, path, and zero-trust invariants.
    pub fn validate(&self) -> Result<()> {
        if self.version != PROJECT_CONFIG_VERSION {
            bail!(
                "unsupported pumice.toml version {} (expected {})",
                self.version,
                PROJECT_CONFIG_VERSION
            );
        }

        validate_runtime(&self.runtime)?;
        if let Some(ref profile) = self.remote.profile {
            validate_profile_name(profile)
                .with_context(|| format!("invalid [remote].profile `{profile}`"))?;
        }
        validate_workspace(&self.workspace)?;
        if self.disk.is_some() && self.cache.is_some() {
            bail!("[disk] and [cache] cannot both be set in pumice.toml");
        }
        if let Some(ref disk) = self.disk {
            validate_disk(disk)?;
        }
        if let Some(ref cache) = self.cache {
            validate_cache(cache)?;
        }
        validate_network(&self.network)?;
        if let Some(ref warm) = self.warm {
            validate_warm(warm)?;
        }
        validate_secrets(&self.secrets)?;
        Ok(())
    }
}

impl LoadedProjectConfig {
    /// Resolve `[workspace].dir` relative to the directory containing `pumice.toml`.
    #[must_use]
    pub fn resolve_workspace_dir(&self) -> Option<PathBuf> {
        self.config.workspace.dir.as_ref().map(|dir| {
            if dir.is_absolute() {
                dir.clone()
            } else {
                self.root_dir.join(dir)
            }
        })
    }

    /// Convert `[[secrets]]` entries to `SecretPlaceholderConfig`, resolving relative `host_file`
    /// paths against the directory containing `pumice.toml`.
    #[must_use]
    pub fn resolve_secret_configs(&self) -> Vec<SecretPlaceholderConfig> {
        self.config
            .secrets
            .iter()
            .map(|secret| {
                let host_file_path = match &secret.host_file {
                    Some(path) if path.is_absolute() => path.display().to_string(),
                    Some(path) => self.root_dir.join(path).display().to_string(),
                    None => String::new(),
                };
                SecretPlaceholderConfig {
                    name: secret.name.clone(),
                    allowed_hosts: secret.allowed_hosts.clone(),
                    host_env_var: secret.host_env_var.clone().unwrap_or_default(),
                    host_file_path,
                    placeholder: secret.placeholder.clone().unwrap_or_default(),
                    inject_query: secret.inject_query,
                    inject_body: secret.inject_body,
                }
            })
            .collect()
    }

    /// Convert `[disk]` or `[cache]` into `PersistentDiskConfig`.
    #[must_use]
    pub fn resolve_disk_config(&self) -> Option<PersistentDiskConfig> {
        if let Some(ref disk) = self.config.disk {
            return Some(PersistentDiskConfig {
                disk_id: disk.id.clone(),
                mount_path: disk.mount_path.clone().unwrap_or_default(),
                read_only: disk.read_only,
                cache_key: String::new(),
            });
        }
        self.config
            .cache
            .as_ref()
            .map(|cache| PersistentDiskConfig {
                disk_id: String::new(),
                mount_path: cache.mount_path.clone().unwrap_or_default(),
                read_only: cache.read_only,
                cache_key: cache.key.clone(),
            })
    }

    /// Resolve a script path inside `[warm]` relative to the directory containing `pumice.toml`.
    #[must_use]
    pub fn resolve_project_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.root_dir.join(path)
        }
    }
}

fn validate_warm(warm: &WarmProjectConfig) -> Result<()> {
    if warm.oci_image_digest.trim().is_empty() {
        bail!("[warm].oci_image_digest must not be empty");
    }
    if warm.setup_script.is_some() && warm.setup_script_file.is_some() {
        bail!("[warm].setup_script and [warm].setup_script_file cannot both be set");
    }
    if let Some(ref p) = warm.setup_script_file
        && p.as_os_str().is_empty()
    {
        bail!("[warm].setup_script_file must not be empty");
    }
    if warm.vcpus == Some(0) {
        bail!("[warm].vcpus must be greater than 0");
    }
    if let Some(mem) = warm.mem_mib
        && mem < 64
    {
        bail!("[warm].mem_mib must be at least 64");
    }
    if warm.cache_refresh_script.is_some() && warm.cache_refresh_script_file.is_some() {
        bail!(
            "[warm].cache_refresh_script and [warm].cache_refresh_script_file cannot both be set"
        );
    }
    let has_cache_script =
        warm.cache_refresh_script.is_some() || warm.cache_refresh_script_file.is_some();
    if has_cache_script && warm.cache_key.as_deref().is_none_or(str::is_empty) {
        bail!("[warm].cache_key is required when cache_refresh_script(_file) is set");
    }
    if let Some(ref key) = warm.cache_key {
        validate_storage_attachment(
            key,
            warm.cache_mount_path.as_deref(),
            "[warm].cache_key",
            "[warm].cache_mount_path",
        )?;
    }
    if let Some(size) = warm.cache_size_mib
        && size < 64
    {
        bail!("[warm].cache_size_mib must be at least 64");
    }
    Ok(())
}

fn validate_runtime(rt: &RuntimeProjectConfig) -> Result<()> {
    if rt.vcpus == Some(0) {
        bail!("[runtime].vcpus must be greater than 0");
    }
    if rt.mem_mib == Some(0) {
        bail!("[runtime].mem_mib must be greater than 0");
    }
    if let Some(ref image) = rt.image
        && image.trim().is_empty()
    {
        bail!("[runtime].image must not be empty");
    }
    if let Some(ref cp) = rt.checkpoint
        && cp.trim().is_empty()
    {
        bail!("[runtime].checkpoint must not be empty");
    }
    Ok(())
}

fn validate_guest_abs_path(path: &str, field: &str) -> Result<()> {
    if path.contains('\0') {
        bail!("{field} cannot contain NUL bytes");
    }
    if path.is_empty() || !path.starts_with('/') {
        bail!("{field} `{path}` must start with '/'");
    }
    if Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("{field} `{path}` cannot contain '..'");
    }
    Ok(())
}

fn validate_workspace(ws: &WorkspaceProjectConfig) -> Result<()> {
    if ws.dir.is_some() && ws.branch.is_some() {
        bail!("[workspace].dir and [workspace].branch cannot both be set");
    }
    if let Some(ref dir) = ws.dir
        && dir.as_os_str().is_empty()
    {
        bail!("[workspace].dir must not be empty");
    }
    if let Some(ref branch) = ws.branch
        && branch.trim().is_empty()
    {
        bail!("[workspace].branch must not be empty");
    }
    if let Some(ref mount) = ws.mount_path {
        validate_guest_abs_path(mount, "[workspace].mount_path")?;
    }
    Ok(())
}

fn validate_storage_attachment(
    id_or_key: &str,
    mount_path: Option<&str>,
    id_field: &str,
    mount_field: &str,
) -> Result<()> {
    if id_or_key.is_empty()
        || id_or_key == "."
        || id_or_key == ".."
        || id_or_key.contains('/')
        || id_or_key.contains(':')
        || id_or_key.chars().any(char::is_whitespace)
    {
        bail!(
            "{id_field} `{id_or_key}` must be non-empty and cannot be `.`/`..` or contain whitespace, '/', or ':'"
        );
    }
    if let Some(mount) = mount_path {
        validate_guest_abs_path(mount, mount_field)?;
    }
    Ok(())
}

fn validate_disk(disk: &DiskProjectConfig) -> Result<()> {
    validate_storage_attachment(
        &disk.id,
        disk.mount_path.as_deref(),
        "[disk].id",
        "[disk].mount_path",
    )
}

fn validate_cache(cache: &CacheProjectConfig) -> Result<()> {
    validate_storage_attachment(
        &cache.key,
        cache.mount_path.as_deref(),
        "[cache].key",
        "[cache].mount_path",
    )
}

fn validate_host_list(hosts: &[String], field: &str) -> Result<()> {
    if hosts.iter().any(|h| h.trim().is_empty()) {
        bail!("{field} entries must not be empty");
    }
    Ok(())
}

fn validate_network(net: &NetworkProjectConfig) -> Result<()> {
    validate_host_list(&net.allow_hosts, "[network].allow_hosts")?;
    validate_host_list(&net.upstream_tls_hosts, "[network].upstream_tls_hosts")?;
    validate_host_list(&net.mitm_hosts, "[network].mitm_hosts")?;

    if !net.upstream_tls_hosts.is_empty()
        && net.upstream_tls_mode != Some(UpstreamTlsModeConfig::Matched)
    {
        bail!("[network].upstream_tls_hosts requires upstream_tls_mode = \"matched\"");
    }
    if net.upstream_tls_mode == Some(UpstreamTlsModeConfig::Matched)
        && net.upstream_tls_hosts.is_empty()
    {
        bail!("[network].upstream_tls_mode = \"matched\" requires non-empty upstream_tls_hosts");
    }
    if !net.enable_mitm && !net.mitm_hosts.is_empty() {
        bail!("[network].mitm_hosts requires enable_mitm = true");
    }
    if let Some(ref ca_path) = net.mitm_ca_guest_path {
        if ca_path.trim().is_empty() {
            bail!("[network].mitm_ca_guest_path must not be empty");
        }
        if !net.enable_mitm {
            bail!("[network].mitm_ca_guest_path requires enable_mitm = true");
        }
    }
    Ok(())
}

fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate_secrets(secrets: &[SecretProjectConfig]) -> Result<()> {
    let mut seen = HashSet::with_capacity(secrets.len());
    for secret in secrets {
        if !is_valid_env_name(&secret.name) {
            bail!(
                "invalid [[secrets]].name `{}`: expected ASCII identifier [A-Za-z_][A-Za-z0-9_]*",
                secret.name
            );
        }
        if matches!(
            secret.name.to_ascii_uppercase().as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY"
        ) {
            bail!(
                "[[secrets]].name `{}` conflicts with reserved proxy env var",
                secret.name
            );
        }
        if !seen.insert(secret.name.as_str()) {
            bail!("duplicate [[secrets]].name `{}`", secret.name);
        }

        match (&secret.host_env_var, &secret.host_file) {
            (Some(var), None) => {
                if var.is_empty()
                    || var.contains('=')
                    || var.contains('\0')
                    || var.chars().any(char::is_whitespace)
                {
                    bail!(
                        "invalid [[secrets]].host_env_var for `{}`: must be an env var name, never an inline secret",
                        secret.name
                    );
                }
            }
            (None, Some(path)) => {
                if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
                    bail!(
                        "invalid [[secrets]].host_file for `{}`: path must be non-empty",
                        secret.name
                    );
                }
            }
            (Some(_), Some(_)) | (None, None) => {
                bail!(
                    "[[secrets]] `{}` must set exactly one of `host_env_var` or `host_file`",
                    secret.name
                );
            }
        }

        if secret.allowed_hosts.is_empty() {
            bail!(
                "[[secrets]] `{}` must declare at least one host in `allowed_hosts`",
                secret.name
            );
        }
        validate_host_list(&secret.allowed_hosts, "[[secrets]].allowed_hosts")?;

        if let Some(ref placeholder) = secret.placeholder
            && (placeholder.is_empty()
                || placeholder.contains('\0')
                || placeholder.chars().any(char::is_whitespace))
        {
            bail!(
                "invalid [[secrets]].placeholder for `{}`: must be non-empty without whitespace",
                secret.name
            );
        }
    }
    Ok(())
}

/// Walk upward from `start_dir` looking for `pumice.toml`.
#[must_use]
pub fn discover_project_config(start_dir: &Path) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join(PROJECT_CONFIG_FILENAME);
        if candidate.is_file() {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

/// Load and validate `pumice.toml` from an explicit file path.
pub fn load_project_config_from_path(path: &Path) -> Result<LoadedProjectConfig> {
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("failed to determine current working directory")?
            .join(path)
    };
    let raw = std::fs::read_to_string(&abs_path)
        .with_context(|| format!("failed to read project config `{}`", abs_path.display()))?;
    let config = ProjectConfig::parse_str(&raw)
        .with_context(|| format!("invalid project config `{}`", abs_path.display()))?;
    let root_dir = abs_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    Ok(LoadedProjectConfig {
        path: abs_path,
        root_dir,
        config,
    })
}

/// Load an explicit project config or auto-discover `pumice.toml` upward from CWD.
pub fn load_project_config(
    explicit_path: Option<&Path>,
    disable_auto: bool,
) -> Result<Option<LoadedProjectConfig>> {
    if explicit_path.is_some() && disable_auto {
        bail!("--config cannot be combined with --no-project-config");
    }
    if let Some(path) = explicit_path {
        return load_project_config_from_path(path).map(Some);
    }
    if disable_auto {
        return Ok(None);
    }
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let Some(found) = discover_project_config(&cwd) else {
        return Ok(None);
    };
    load_project_config_from_path(&found).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_valid_project_config() {
        let raw = r#"
version = 1

[runtime]
image = "rust:1.85"
checkpoint = "cp-rust-warm"
vcpus = 4
mem_mib = 4096
boot_timeout_ms = 20000
env = { RUST_BACKTRACE = "1" }
labels = { team = "infra" }

[remote]
profile = "gpu-host"

[workspace]
dir = "."
mount_path = "/workspace"
git = true

[disk]
id = "cargo-cache"
mount_path = "/cargo-cache"
read_only = true

[network]
enabled = true
allow_hosts = ["crates.io:443", "api.openai.com:443"]
deny_connect = true
upstream_tls_mode = "matched"
upstream_tls_hosts = ["api.openai.com"]
enable_mitm = true
mitm_hosts = ["api.openai.com:443"]
mitm_ca_guest_path = "/etc/ssl/pumice-mitm.crt"

[[secrets]]
name = "OPENAI_API_KEY"
host_env_var = "HOST_OPENAI_KEY"
allowed_hosts = ["api.openai.com"]
placeholder = "pumice_secret_openai"
inject_query = false
inject_body = true
"#;
        let cfg = ProjectConfig::parse_str(raw).unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.runtime.vcpus, Some(4));
        assert_eq!(cfg.remote.profile.as_deref(), Some("gpu-host"));
        assert_eq!(
            cfg.network.upstream_tls_mode,
            Some(UpstreamTlsModeConfig::Matched)
        );
        assert_eq!(cfg.secrets.len(), 1);
    }

    #[test]
    fn rejects_unknown_fields_and_inline_secret_literals() {
        let with_secret_value = r#"
version = 1

[[secrets]]
name = "API_KEY"
host_env_var = "HOST_API_KEY"
secret_value = "sk-live-oops"
allowed_hosts = ["api.example.com"]
"#;
        let _ = ProjectConfig::parse_str(with_secret_value).unwrap_err();

        let with_key_eq_val = r#"
version = 1

[[secrets]]
name = "API_KEY"
host_env_var = "HOST_API_KEY=sk-live-oops"
allowed_hosts = ["api.example.com"]
"#;
        let _ = ProjectConfig::parse_str(with_key_eq_val).unwrap_err();

        let with_both_sources = r#"
version = 1

[[secrets]]
name = "API_KEY"
host_env_var = "HOST_API_KEY"
host_file = "./secret.txt"
allowed_hosts = ["api.example.com"]
"#;
        let _ = ProjectConfig::parse_str(with_both_sources).unwrap_err();

        let with_no_source = r#"
version = 1

[[secrets]]
name = "API_KEY"
allowed_hosts = ["api.example.com"]
"#;
        let _ = ProjectConfig::parse_str(with_no_source).unwrap_err();
    }

    #[test]
    fn rejects_invalid_version_runtime_workspace_disk_and_network() {
        let _ = ProjectConfig::parse_str("version = 2\n").unwrap_err();
        let _ = ProjectConfig::parse_str("[runtime]\nvcpus = 0\n").unwrap_err();
        let _ = ProjectConfig::parse_str("[runtime]\nmem_mib = 0\n").unwrap_err();
        let _ =
            ProjectConfig::parse_str("[workspace]\ndir = \".\"\nbranch = \"main\"\n").unwrap_err();
        let _ = ProjectConfig::parse_str("[workspace]\nmount_path = \"relative\"\n").unwrap_err();
        let _ = ProjectConfig::parse_str("[disk]\nid = \"bad/id\"\n").unwrap_err();
        let _ =
            ProjectConfig::parse_str("[network]\nupstream_tls_hosts = [\"a.com\"]\n").unwrap_err();
        let _ = ProjectConfig::parse_str("[network]\nmitm_hosts = [\"a.com:443\"]\n").unwrap_err();
    }

    #[test]
    fn discovers_upward_and_resolves_relative_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("crates/worker/tests");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            tmp.path().join("pumice.toml"),
            r#"
version = 1

[workspace]
dir = "./repo"

[[secrets]]
name = "TOKEN"
host_file = "./secrets/token.txt"
allowed_hosts = ["api.example.com"]
"#,
        )
        .unwrap();

        let discovered = discover_project_config(&nested).unwrap();
        assert_eq!(discovered, tmp.path().join("pumice.toml"));

        let loaded = load_project_config_from_path(&discovered).unwrap();
        assert_eq!(
            loaded.resolve_workspace_dir(),
            Some(tmp.path().join("./repo"))
        );
        let secrets = loaded.resolve_secret_configs();
        assert_eq!(secrets.len(), 1);
        assert_eq!(
            secrets[0].host_file_path,
            tmp.path().join("./secrets/token.txt").display().to_string()
        );
    }

    #[test]
    fn parses_cache_section_and_rejects_disk_plus_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pumice.toml");
        std::fs::write(
            &path,
            r#"
version = 1

[cache]
key = "rust-deps"
mount_path = "/cargo-cache"
read_only = true
"#,
        )
        .unwrap();
        let loaded = load_project_config_from_path(&path).unwrap();
        let resolved = loaded.resolve_disk_config().unwrap();
        assert!(resolved.disk_id.is_empty());
        assert_eq!(resolved.cache_key, "rust-deps");
        assert_eq!(resolved.mount_path, "/cargo-cache");
        assert!(resolved.read_only);

        let _ = ProjectConfig::parse_str(
            r#"
version = 1

[disk]
id = "d1"

[cache]
key = "c1"
"#,
        )
        .unwrap_err();
    }

    #[test]
    fn parses_and_validates_warm_section() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("pumice.toml");
        std::fs::write(
            &path,
            r#"
version = 1

[warm]
oci_image_digest = "sha256:rust-1.85"
setup_script_file = "./scripts/setup.sh"
arch = "x86_64"
vcpus = 2
mem_mib = 1024
labels = { tier = "untrusted-pr" }
cache_key = "cargo-main"
cache_mount_path = "/cache"
cache_size_mib = 2048
cache_refresh_script = "cargo fetch --locked"
"#,
        )
        .unwrap();
        let loaded = load_project_config_from_path(&path).unwrap();
        let warm = loaded.config.warm.as_ref().unwrap();
        assert_eq!(warm.oci_image_digest, "sha256:rust-1.85");
        assert_eq!(
            loaded.resolve_project_path(warm.setup_script_file.as_ref().unwrap()),
            tmp.path().join("./scripts/setup.sh")
        );

        let _ = ProjectConfig::parse_str(
            r#"
version = 1
[warm]
oci_image_digest = "sha256:img"
cache_refresh_script = "cargo fetch"
"#,
        )
        .unwrap_err();

        let _ = ProjectConfig::parse_str(
            r#"
version = 1
[warm]
oci_image_digest = "sha256:img"
setup_script = "echo hi"
setup_script_file = "./a.sh"
"#,
        )
        .unwrap_err();
    }
}

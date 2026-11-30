//! Local remote profile store (`$PUMICE_CONFIG`, `$XDG_CONFIG_HOME/pumice/config.json`,
//! or `$HOME/.config/pumice/config.json`).

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::builder::{OsStringValueParser, TypedValueParser};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::remote_http::{normalize_bearer_token, validate_remote_url};

/// Current schema version for `pumice` remote profile config files.
pub const PROFILE_CONFIG_VERSION: u32 = 1;

/// Actionable setup hint emitted when a remote-only command is invoked without a URL or active profile.
pub const REMOTE_SETUP_HINT: &str =
    "Run: pumice remote add home --url https://... --token ... --use";

fn default_config_version() -> u32 {
    PROFILE_CONFIG_VERSION
}

/// On-disk JSON store for named remote `pumiced` gateway profiles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, RemoteProfile>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            version: PROFILE_CONFIG_VERSION,
            active_profile: None,
            profiles: BTreeMap::new(),
        }
    }
}

/// Stored connection parameters for a single named remote `pumiced` gateway.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteProfile {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
}

impl fmt::Debug for RemoteProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteProfile")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert", &self.ca_cert)
            .finish()
    }
}

/// Resolved remote connection parameters merged from CLI overrides, env vars, and a stored profile.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedRemoteConnection {
    pub url: String,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub profile_name: Option<String>,
}

impl fmt::Debug for ResolvedRemoteConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedRemoteConnection")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert", &self.ca_cert)
            .field("profile_name", &self.profile_name)
            .finish()
    }
}

/// Resolve the local profile configuration file path:
/// `PUMICE_CONFIG` -> `$XDG_CONFIG_HOME/pumice/config.json` -> `$HOME/.config/pumice/config.json`.
///
/// # Errors
/// Returns an error if none of `PUMICE_CONFIG`, `XDG_CONFIG_HOME`, or `HOME` are set and non-empty.
pub fn resolve_config_path() -> Result<PathBuf> {
    if let Ok(path) = env::var("PUMICE_CONFIG")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    if let Ok(xdg_config) = env::var("XDG_CONFIG_HOME")
        && !xdg_config.is_empty()
    {
        return Ok(PathBuf::from(xdg_config).join("pumice").join("config.json"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("pumice")
            .join("config.json"));
    }
    bail!("cannot determine pumice config path: set PUMICE_CONFIG, XDG_CONFIG_HOME, or HOME");
}

/// Validate a remote profile name (`[a-zA-Z0-9._-]`, non-empty, no `/` or `..`).
///
/// # Errors
/// Returns an error if `name` is empty, `.`, contains `..`, contains path separators, or uses
/// characters outside `[a-zA-Z0-9._-]`.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("profile name must not be empty");
    }
    if name == "." || name.contains("..") {
        bail!("invalid profile name `{name}`: `.` and `..` are not allowed");
    }
    if name.contains('/') || name.contains('\\') {
        bail!("invalid profile name `{name}`: path separators are not allowed");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!(
            "invalid profile name `{name}`: only ASCII letters, digits, `.`, `_`, and `-` are allowed"
        );
    }
    Ok(())
}

/// Clap value parser for `--ca-cert` that defers empty-string handling to
/// [`ignore_empty_env_path`] so `PUMICE_CA_CERT=""` behaves as unset instead of failing parsing.
#[must_use]
pub fn ca_cert_value_parser() -> impl TypedValueParser<Value = PathBuf> {
    OsStringValueParser::new().map(PathBuf::from)
}

/// Treat an empty string as unset when it comes from an empty environment variable (`VAR=""`),
/// while preserving an explicit empty CLI argument (`--flag ""`) so validation rejects it.
#[must_use]
pub fn ignore_empty_env_str(val: Option<String>, env_var: &str) -> Option<String> {
    match val {
        Some(ref s) if s.is_empty() && env::var_os(env_var).is_some_and(|v| v.is_empty()) => None,
        other => other,
    }
}

/// Treat an empty path as unset when it comes from an empty environment variable (`VAR=""`),
/// while preserving an explicit empty CLI argument (`--ca-cert ""`) so validation rejects it.
#[must_use]
pub fn ignore_empty_env_path(val: Option<PathBuf>, env_var: &str) -> Option<PathBuf> {
    match val {
        Some(ref p)
            if p.as_os_str().is_empty() && env::var_os(env_var).is_some_and(|v| v.is_empty()) =>
        {
            None
        }
        other => other,
    }
}

fn validate_ca_cert_path(ca_cert: Option<PathBuf>) -> Result<Option<PathBuf>> {
    match ca_cert {
        Some(path)
            if path.as_os_str().is_empty()
                || path.to_str().is_some_and(|s| s.trim().is_empty()) =>
        {
            bail!("--ca-cert path must not be empty");
        }
        other => Ok(other),
    }
}

impl ProfileConfig {
    /// Load profile config from the resolved config path, returning [`ProfileConfig::default`] if
    /// the file does not yet exist.
    ///
    /// # Errors
    /// Returns an error if the path cannot be resolved, read, or parsed as JSON.
    pub fn load_or_default() -> Result<Self> {
        let path = resolve_config_path()?;
        Self::load_or_default_from_path(&path)
    }

    /// Load profile config from `path`, returning [`ProfileConfig::default`] if `path` does not
    /// exist.
    ///
    /// # Errors
    /// Returns an error if `path` exists but cannot be read or parsed as JSON.
    pub fn load_or_default_from_path(path: &Path) -> Result<Self> {
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to read pumice config `{}`", path.display()));
            }
        };
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse pumice config `{}`", path.display()))?;
        Ok(cfg)
    }

    /// Save profile config atomically (temp file + rename) to the resolved config path with `0o600`
    /// file permissions and `0o700` parent directory permissions on Unix.
    ///
    /// # Errors
    /// Returns an error if the path cannot be resolved, directory creation/chmod fails, or atomic
    /// write fails.
    pub fn save(&self) -> Result<PathBuf> {
        let path = resolve_config_path()?;
        self.save_to_path(&path)?;
        Ok(path)
    }

    /// Save profile config atomically (temp file + rename) to `path` with `0o600` file permissions
    /// and `0o700` parent directory permissions on Unix.
    ///
    /// # Errors
    /// Returns an error if directory creation/chmod, serialization, or atomic persist fails.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;

        let mut json_bytes =
            serde_json::to_vec_pretty(self).context("failed to serialize pumice profile config")?;
        json_bytes.push(b'\n');

        let mut tmp = NamedTempFile::new_in(parent).with_context(|| {
            format!(
                "failed to create temporary config file in `{}`",
                parent.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .context("failed to set 0600 permissions on temporary config file")?;
        }
        tmp.write_all(&json_bytes)
            .context("failed to write temporary config file")?;
        tmp.as_file()
            .sync_all()
            .context("failed to sync temporary config file")?;
        tmp.persist(path).map_err(|err| {
            anyhow::anyhow!(
                "failed to persist config file `{}`: {}",
                path.display(),
                err.error
            )
        })?;
        Ok(())
    }

    /// Insert or update a validated remote profile and optionally mark it active.
    ///
    /// # Errors
    /// Returns an error if `name`, `url`, or `token` are invalid, or if resolving a relative
    /// `ca_cert` path fails.
    pub fn upsert_profile(
        &mut self,
        name: &str,
        url: &str,
        token: Option<String>,
        ca_cert: Option<PathBuf>,
        set_active: bool,
    ) -> Result<()> {
        validate_profile_name(name)?;
        let trimmed_url = url.trim().to_owned();
        validate_remote_url(&trimmed_url)?;
        let normalized_token = normalize_bearer_token(token)?;
        let validated_ca = validate_ca_cert_path(ca_cert)?;
        let resolved_ca = match validated_ca {
            Some(path) if path.is_relative() => {
                let cwd = env::current_dir()
                    .context("failed to determine current working directory for --ca-cert")?;
                Some(cwd.join(path))
            }
            other => other,
        };

        self.profiles.insert(
            name.to_owned(),
            RemoteProfile {
                url: trimmed_url,
                token: normalized_token,
                ca_cert: resolved_ca,
            },
        );
        if set_active {
            self.active_profile = Some(name.to_owned());
        }
        Ok(())
    }

    /// Set the active remote profile to an existing profile `name`.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or does not exist in `self.profiles`.
    pub fn set_active(&mut self, name: &str) -> Result<()> {
        validate_profile_name(name)?;
        if !self.profiles.contains_key(name) {
            bail!(
                "remote profile `{name}` not found (run `pumice remote ls` to inspect configured profiles)"
            );
        }
        self.active_profile = Some(name.to_owned());
        Ok(())
    }

    /// Remove a remote profile `name`, clearing `active_profile` if it pointed to `name`.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or does not exist in `self.profiles`.
    pub fn remove_profile(&mut self, name: &str) -> Result<bool> {
        validate_profile_name(name)?;
        if self.profiles.remove(name).is_none() {
            bail!("remote profile `{name}` not found");
        }
        let was_active = self.active_profile.as_deref() == Some(name);
        if was_active {
            self.active_profile = None;
        }
        Ok(was_active)
    }
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    let existed = dir.exists();
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create config directory `{}`", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !existed || dir.file_name().is_some_and(|n| n == "pumice") {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| {
                format!("failed to set 0700 permissions on `{}`", dir.display())
            })?;
        }
    }
    Ok(())
}

/// Resolve remote HTTP/HTTPS gateway connection details from explicit CLI/env flags and the
/// local remote profile store.
///
/// - When `explicit_profile` (or `PUMICE_PROFILE`) is set, loads that named profile and allows
///   `explicit_url`, `explicit_token`, and `explicit_ca_cert` to override individual fields.
/// - When `explicit_profile` is absent and `explicit_url` is set, returns the explicit overrides
///   without consulting `active_profile`.
/// - When both `explicit_profile` and `explicit_url` are absent:
///   - If `allow_active_default` is `false` (used by `workspace` and `pumice mcp` server so local
///     UDS/gRPC behavior stays 100% unchanged), returns `Ok(None)`.
///   - If `allow_active_default` is `true` (used by `pumice token` and `pumice mcp config`), falls
///     back to `active_profile` if configured, or returns `Ok(None)`.
///
/// # Errors
/// Returns an error if a named profile is invalid or missing, if `active_profile` references a
/// nonexistent entry, or if reading/parsing the config file fails.
pub fn resolve_remote_connection(
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
    allow_active_default: bool,
) -> Result<Option<ResolvedRemoteConnection>> {
    let config_path = resolve_config_path();
    let explicit_ca_cert = validate_ca_cert_path(explicit_ca_cert)?;
    let profile_arg =
        explicit_profile.or_else(|| env::var("PUMICE_PROFILE").ok().filter(|s| !s.is_empty()));
    match config_path {
        Ok(ref path) => resolve_remote_connection_with_path(
            Some(path.as_path()),
            explicit_url,
            explicit_token,
            explicit_ca_cert,
            profile_arg,
            allow_active_default,
            None,
        ),
        Err(err) => resolve_remote_connection_with_path(
            None,
            explicit_url,
            explicit_token,
            explicit_ca_cert,
            profile_arg,
            allow_active_default,
            Some(err),
        ),
    }
}

fn resolve_remote_connection_with_path(
    config_path: Option<&Path>,
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    profile_arg: Option<String>,
    allow_active_default: bool,
    path_err: Option<anyhow::Error>,
) -> Result<Option<ResolvedRemoteConnection>> {
    if let Some(profile_name) = profile_arg {
        validate_profile_name(&profile_name)?;
        let path = match config_path {
            Some(p) => p,
            None => return Err(path_err.unwrap_or_else(|| anyhow::anyhow!("missing config path"))),
        };
        let cfg = ProfileConfig::load_or_default_from_path(path)?;
        let Some(profile) = cfg.profiles.get(&profile_name) else {
            bail!(
                "remote profile `{profile_name}` not found in `{}` ({REMOTE_SETUP_HINT})",
                path.display()
            );
        };
        return Ok(Some(ResolvedRemoteConnection {
            url: explicit_url.unwrap_or_else(|| profile.url.clone()),
            token: explicit_token.or_else(|| profile.token.clone()),
            ca_cert: explicit_ca_cert.or_else(|| profile.ca_cert.clone()),
            profile_name: Some(profile_name),
        }));
    }

    if let Some(url) = explicit_url {
        return Ok(Some(ResolvedRemoteConnection {
            url,
            token: explicit_token,
            ca_cert: explicit_ca_cert,
            profile_name: None,
        }));
    }

    if !allow_active_default {
        return Ok(None);
    }

    let Some(path) = config_path else {
        return Ok(None);
    };
    let cfg = ProfileConfig::load_or_default_from_path(path)?;
    let Some(active_name) = cfg.active_profile else {
        return Ok(None);
    };
    let Some(profile) = cfg.profiles.get(&active_name) else {
        bail!(
            "active remote profile `{active_name}` not found in `{}` ({REMOTE_SETUP_HINT})",
            path.display()
        );
    };

    Ok(Some(ResolvedRemoteConnection {
        url: profile.url.clone(),
        token: explicit_token.or_else(|| profile.token.clone()),
        ca_cert: explicit_ca_cert.or_else(|| profile.ca_cert.clone()),
        profile_name: Some(active_name),
    }))
}

/// Resolve a required remote connection (falling back to `active_profile`), failing with an
/// actionable setup hint if neither a URL nor an active profile is configured.
///
/// # Errors
/// Returns an error if resolution fails or if no remote URL or active profile is configured.
pub fn require_remote_connection(
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
) -> Result<ResolvedRemoteConnection> {
    match resolve_remote_connection(
        explicit_url,
        explicit_token,
        explicit_ca_cert,
        explicit_profile,
        true,
    )? {
        Some(conn) => Ok(conn),
        None => bail!("no remote URL or active profile configured. {REMOTE_SETUP_HINT}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_profile_names_strictly() {
        for valid in ["home", "prod-eu.1_a", "a", ".hidden", "v2_box"] {
            validate_profile_name(valid).unwrap_or_else(|e| panic!("expected valid {valid}: {e}"));
        }
        for invalid in [
            "", ".", "..", "a..b", "..a", "a/b", "a\\b", "bad name", "bad@name",
        ] {
            assert!(
                validate_profile_name(invalid).is_err(),
                "expected invalid profile name: {invalid:?}"
            );
        }
    }

    #[test]
    fn debug_redacts_tokens() {
        let profile = RemoteProfile {
            url: "https://kvm-host:8443".to_owned(),
            token: Some("secret-operator-token".to_owned()),
            ca_cert: None,
        };
        let p_dbg = format!("{profile:?}");
        assert!(!p_dbg.contains("secret-operator-token"));
        assert!(p_dbg.contains("[REDACTED]"));

        let resolved = ResolvedRemoteConnection {
            url: "https://kvm-host:8443".to_owned(),
            token: Some("secret-agent-token".to_owned()),
            ca_cert: None,
            profile_name: Some("home".to_owned()),
        };
        let r_dbg = format!("{resolved:?}");
        assert!(!r_dbg.contains("secret-agent-token"));
        assert!(r_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn atomic_save_sets_private_permissions_and_round_trips() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("pumice").join("config.json");

        let mut cfg = ProfileConfig::default();
        cfg.upsert_profile(
            "home",
            "https://kvm-host:8443",
            Some("tok-123".to_owned()),
            Some(PathBuf::from("/etc/pumice/ca.pem")),
            true,
        )
        .unwrap();
        cfg.save_to_path(&cfg_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(cfg_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }

        let loaded = ProfileConfig::load_or_default_from_path(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(loaded.active_profile.as_deref(), Some("home"));
    }

    #[test]
    fn resolves_connection_with_overrides_and_active_default_rules() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("config.json");
        let mut cfg = ProfileConfig::default();
        cfg.upsert_profile(
            "home",
            "https://home.example:8443",
            Some("home-tok".to_owned()),
            Some(PathBuf::from("/etc/pumice/home.pem")),
            true,
        )
        .unwrap();
        cfg.upsert_profile(
            "lab",
            "http://127.0.0.1:8080",
            Some("lab-tok".to_owned()),
            None,
            false,
        )
        .unwrap();
        cfg.save_to_path(&cfg_path).unwrap();

        // 1. No URL, no profile, allow_active_default = false -> None (keeps UDS mode).
        let uds = resolve_remote_connection_with_path(
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(uds.is_none());

        // 2. No URL, no profile, allow_active_default = true -> active_profile (`home`).
        let active = resolve_remote_connection_with_path(
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(active.url, "https://home.example:8443");
        assert_eq!(active.token.as_deref(), Some("home-tok"));
        assert_eq!(active.ca_cert, Some(PathBuf::from("/etc/pumice/home.pem")));
        assert_eq!(active.profile_name.as_deref(), Some("home"));

        // 3. Explicit URL without profile does NOT inherit token/ca_cert from active profile.
        let explicit_only = resolve_remote_connection_with_path(
            Some(&cfg_path),
            Some("https://other.example:8443".to_owned()),
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(explicit_only.url, "https://other.example:8443");
        assert_eq!(explicit_only.token, None);
        assert_eq!(explicit_only.ca_cert, None);
        assert_eq!(explicit_only.profile_name, None);

        // 4. Named profile + individual field overrides.
        let overridden = resolve_remote_connection_with_path(
            Some(&cfg_path),
            Some("https://override.example:9443".to_owned()),
            Some("override-tok".to_owned()),
            Some(PathBuf::from("/tmp/override.pem")),
            Some("lab".to_owned()),
            false,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(overridden.url, "https://override.example:9443");
        assert_eq!(overridden.token.as_deref(), Some("override-tok"));
        assert_eq!(overridden.ca_cert, Some(PathBuf::from("/tmp/override.pem")));
        assert_eq!(overridden.profile_name.as_deref(), Some("lab"));
    }
}

//! Zero-trust host-side secret vault, opaque placeholder tokens, in-flight request injection,
//! and response scrubbing.
//!
//! Real credentials live strictly inside host memory wrapped in [`SecretValue`] (zeroized on drop
//! and redacted in `Debug`). Guests only ever receive opaque [`PlaceholderToken`] values via
//! [`SecretVault::guest_env`]. On outbound HTTP requests, the proxy substitutes placeholders
//! strictly when the normalized destination host matches that secret's allowlist, blocks
//! cross-host exfiltration attempts, and scrubs any echoed real secrets out of upstream responses
//! before bytes ever return to the guest.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{HeaderMap, Uri};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{SecretError, SecretInjectionError};
use crate::policy::{
    HostPattern, normalize_and_validate_http_method, normalize_and_validate_methods,
    normalize_host, normalize_http_path, path_matches_prefix, sanitize_path_for_error,
    validate_path_prefixes,
};

/// Minimum length in bytes for a caller-provided placeholder token to prevent accidental
/// matching of short common words.
pub const MIN_PLACEHOLDER_LEN: usize = 8;

/// Prefix used for auto-generated high-entropy opaque placeholder tokens.
pub const GENERATED_PLACEHOLDER_PREFIX: &str = "pumice_secret_";

/// Host-side real credential material that is zeroized on drop and always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    inner: String,
}

impl SecretValue {
    /// Wrap a raw secret string after validating it is non-empty and contains no CR/LF/NUL bytes.
    ///
    /// # Errors
    /// Returns [`SecretError::InvalidSecretValue`] if the value is empty or contains `\r`, `\n`,
    /// or `\0`.
    pub fn try_new(name: &str, value: impl Into<String>) -> Result<Self, SecretError> {
        let inner = value.into();
        if inner.is_empty() {
            return Err(SecretError::InvalidSecretValue {
                name: name.to_owned(),
                reason: "secret value cannot be empty",
            });
        }
        if inner.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(SecretError::InvalidSecretValue {
                name: name.to_owned(),
                reason: "secret value cannot contain CR, LF, or NUL bytes",
            });
        }
        Ok(Self { inner })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Opaque placeholder token safe to inject into guest environment variables and snapshots.
///
/// Generated tokens use the prefix `pumice_secret_` followed by 32 CSPRNG hex characters
/// (unreserved ASCII characters that survive URL and header transport intact).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PlaceholderToken(String);

impl PlaceholderToken {
    /// Generate a fresh high-entropy opaque placeholder token.
    #[must_use]
    pub fn generate() -> Self {
        Self(format!(
            "{GENERATED_PLACEHOLDER_PREFIX}{}",
            Uuid::new_v4().simple()
        ))
    }

    /// Validate a caller-supplied placeholder token.
    ///
    /// # Errors
    /// Returns [`SecretError::InvalidPlaceholder`] if shorter than [`MIN_PLACEHOLDER_LEN`],
    /// non-ASCII, or containing whitespace/control characters.
    pub fn try_new(token: impl Into<String>) -> Result<Self, SecretError> {
        let s = token.into();
        if s.len() < MIN_PLACEHOLDER_LEN {
            return Err(SecretError::InvalidPlaceholder {
                reason: "placeholder token must be at least 8 bytes",
            });
        }
        if !s.is_ascii()
            || s.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(SecretError::InvalidPlaceholder {
                reason: "placeholder token must contain only printable non-whitespace ASCII",
            });
        }
        Ok(Self(s))
    }

    /// Borrow the token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PlaceholderToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlaceholderToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for PlaceholderToken {
    type Error = SecretError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<PlaceholderToken> for String {
    fn from(value: PlaceholderToken) -> Self {
        value.0
    }
}

/// Request components where a secret's placeholder may be substituted on allowlisted hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectionTargets {
    #[serde(default)]
    headers: bool,
    #[serde(default)]
    query: bool,
    #[serde(default)]
    body: bool,
}

impl Default for InjectionTargets {
    fn default() -> Self {
        Self::headers_only()
    }
}

impl InjectionTargets {
    /// Permit substitution only in HTTP headers (including decoded `Authorization: Basic`
    /// credentials). Recommended default to keep secrets out of URLs and bodies.
    #[must_use]
    pub const fn headers_only() -> Self {
        Self {
            headers: true,
            query: false,
            body: false,
        }
    }

    /// Permit substitution in HTTP headers and request bodies.
    #[must_use]
    pub const fn headers_and_body() -> Self {
        Self {
            headers: true,
            query: false,
            body: true,
        }
    }

    /// Permit substitution in HTTP headers, URL path/query, and request bodies.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            headers: true,
            query: true,
            body: true,
        }
    }

    /// Enable header substitution (including `Authorization: Basic`).
    #[must_use]
    pub const fn with_headers(mut self) -> Self {
        self.headers = true;
        self
    }

    /// Enable URL path/query substitution.
    #[must_use]
    pub const fn with_query(mut self) -> Self {
        self.query = true;
        self
    }

    /// Enable request body substitution.
    #[must_use]
    pub const fn with_body(mut self) -> Self {
        self.body = true;
        self
    }

    /// Return whether header substitution is enabled.
    #[must_use]
    pub const fn allows_headers(&self) -> bool {
        self.headers
    }

    /// Return whether query substitution is enabled.
    #[must_use]
    pub const fn allows_query(&self) -> bool {
        self.query
    }

    /// Return whether body substitution is enabled.
    #[must_use]
    pub const fn allows_body(&self) -> bool {
        self.body
    }

    const fn allows_location(&self, location: RequestLocation) -> bool {
        match location {
            RequestLocation::Headers => self.headers,
            RequestLocation::Query => self.query,
            RequestLocation::Body => self.body,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestLocation {
    Headers,
    Query,
    Body,
}

impl RequestLocation {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Headers => "headers",
            Self::Query => "query",
            Self::Body => "body",
        }
    }
}

/// Action taken when a registered placeholder appears on a request whose destination host or
/// request component is not authorized for that secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderMismatchAction {
    /// Reject the outbound request with `403 Forbidden` (recommended zero-trust default).
    #[default]
    RejectRequest,
    /// Leave the opaque placeholder untouched and forward the request without substituting the
    /// real secret.
    LeaveOpaque,
}

/// Binding between a logical secret name, an opaque guest placeholder, the host-side real
/// credential, and the exact host/method/path allowlist where injection is permitted.
#[derive(Clone)]
pub struct SecretBinding {
    name: String,
    placeholder: PlaceholderToken,
    secret: SecretValue,
    allowed_hosts: Vec<HostPattern>,
    targets: InjectionTargets,
    allowed_methods: Vec<String>,
    allowed_path_prefixes: Vec<String>,
}

impl SecretBinding {
    /// Construct a validated [`SecretBinding`].
    ///
    /// # Errors
    /// Returns [`SecretError`] if `name` is invalid, `secret` is invalid, or `allowed_hosts` is
    /// empty.
    pub fn try_new(
        name: impl Into<String>,
        placeholder: PlaceholderToken,
        secret: SecretValue,
        allowed_hosts: Vec<HostPattern>,
        targets: InjectionTargets,
    ) -> Result<Self, SecretError> {
        let name = name.into();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(SecretError::InvalidName {
                name,
                reason: "secret name must be non-empty ASCII alphanumeric, `_`, `-`, or `.`",
            });
        }
        if allowed_hosts.is_empty() {
            return Err(SecretError::EmptyAllowedHosts { name });
        }
        Ok(Self {
            name,
            placeholder,
            secret,
            allowed_hosts,
            targets,
            allowed_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
        })
    }

    /// Construct a validated [`SecretBinding`] scoped to explicit HTTP methods and URL path
    /// prefixes.
    ///
    /// Empty `allowed_methods` permits all HTTP methods; empty `allowed_path_prefixes` permits all
    /// paths.
    ///
    /// # Errors
    /// Returns [`SecretError`] if `name`, `allowed_hosts`, `allowed_methods`, or
    /// `allowed_path_prefixes` are invalid.
    pub fn try_new_scoped(
        name: impl Into<String>,
        placeholder: PlaceholderToken,
        secret: SecretValue,
        allowed_hosts: Vec<HostPattern>,
        targets: InjectionTargets,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Result<Self, SecretError> {
        Self::try_new(name, placeholder, secret, allowed_hosts, targets)?
            .with_scope(allowed_methods, allowed_path_prefixes)
    }

    /// Restrict this [`SecretBinding`] to specific HTTP methods (normalized to uppercase ASCII)
    /// and URL path prefixes (each starting with `/`).
    ///
    /// Empty `allowed_methods` permits any HTTP method; empty `allowed_path_prefixes` permits any
    /// URL path.
    ///
    /// # Errors
    /// Returns [`SecretError::InvalidScope`] if any method token or path prefix is invalid.
    pub fn with_scope(
        mut self,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Result<Self, SecretError> {
        let normalized_methods =
            normalize_and_validate_methods(&allowed_methods).map_err(|(_, reason)| {
                SecretError::InvalidScope {
                    name: self.name.clone(),
                    reason,
                }
            })?;
        let validated_prefixes =
            validate_path_prefixes(&allowed_path_prefixes).map_err(|(_, reason)| {
                SecretError::InvalidScope {
                    name: self.name.clone(),
                    reason,
                }
            })?;
        self.allowed_methods = normalized_methods;
        self.allowed_path_prefixes = validated_prefixes;
        Ok(self)
    }

    /// Logical name of this secret (for example `OPENAI_API_KEY`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Opaque guest-visible placeholder token.
    #[must_use]
    pub fn placeholder(&self) -> &PlaceholderToken {
        &self.placeholder
    }

    /// Allowed destination host patterns for this secret.
    #[must_use]
    pub fn allowed_hosts(&self) -> &[HostPattern] {
        &self.allowed_hosts
    }

    /// Request components where this secret may be substituted.
    #[must_use]
    pub const fn targets(&self) -> InjectionTargets {
        self.targets
    }

    /// Allowed HTTP methods for this secret (empty = all methods).
    #[must_use]
    pub fn allowed_methods(&self) -> &[String] {
        &self.allowed_methods
    }

    /// Allowed URL path prefixes for this secret (empty = all paths).
    #[must_use]
    pub fn allowed_path_prefixes(&self) -> &[String] {
        &self.allowed_path_prefixes
    }

    /// Return `true` if this secret is authorized for injection on `target_host`.
    #[must_use]
    pub fn allows_host(&self, target_host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|pattern| pattern.matches_host(target_host))
    }

    /// Return `true` if this secret is authorized for HTTP `method`.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        self.allows_method_opt(Some(method))
    }

    /// Return `true` if this secret is authorized for request `path` (query string stripped).
    #[must_use]
    pub fn allows_path(&self, path: &str) -> bool {
        if self.allowed_path_prefixes.is_empty() {
            return true;
        }
        let Ok(norm_path) = normalize_http_path(path) else {
            return false;
        };
        self.allowed_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(&norm_path, prefix))
    }

    fn allows_method_opt(&self, method: Option<&str>) -> bool {
        if self.allowed_methods.is_empty() {
            return true;
        }
        let Some(raw_method) = method else {
            return false;
        };
        let Ok(upper) = normalize_and_validate_http_method(raw_method) else {
            return false;
        };
        self.allowed_methods.iter().any(|m| m == &upper)
    }

    fn allows_scope_opt(&self, method: Option<&str>, path: &str) -> bool {
        self.allows_method_opt(method) && self.allows_path(path)
    }
}

impl fmt::Debug for SecretBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBinding")
            .field("name", &self.name)
            .field("placeholder", &self.placeholder)
            .field("secret", &"[REDACTED]")
            .field("allowed_hosts", &self.allowed_hosts)
            .field("targets", &self.targets)
            .field("allowed_methods", &self.allowed_methods)
            .field("allowed_path_prefixes", &self.allowed_path_prefixes)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct EncodedScrubPair {
    secret_names: Vec<String>,
    encoded_real: SecretValue,
    encoded_placeholder: String,
}

impl fmt::Debug for EncodedScrubPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedScrubPair")
            .field("secret_names", &self.secret_names)
            .field("encoded_real", &"[REDACTED]")
            .finish()
    }
}

/// Summary of secrets injected into an outbound HTTP request (names only — never values).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectionReport {
    /// Deduplicated names of secrets substituted into the outbound request.
    pub injected_secret_names: Vec<String>,
    /// Any derived encodings (such as rewritten `Basic` base64 payloads) sent upstream on this
    /// request so response scrubbing can also redact echoed encoded credentials.
    encoded_pairs: Vec<EncodedScrubPair>,
}

/// Summary of real secret values scrubbed out of an inbound HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Deduplicated names of secrets scrubbed from the response.
    pub scrubbed_secret_names: Vec<String>,
    /// Total number of secret occurrences replaced with opaque placeholders.
    pub occurrences: usize,
}

#[derive(Clone)]
struct ScrubEntry {
    secret_name: String,
    placeholder: String,
}

/// Compiled host-side secret vault performing O(n) placeholder injection and response scrubbing.
#[derive(Clone)]
pub struct SecretVault {
    bindings: Vec<SecretBinding>,
    placeholder_matcher: Option<AhoCorasick>,
    secret_matcher: Option<AhoCorasick>,
    scrub_entries: Vec<ScrubEntry>,
    mismatch_action: PlaceholderMismatchAction,
}

impl Default for SecretVault {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVault")
            .field("binding_count", &self.bindings.len())
            .field(
                "secret_names",
                &self
                    .bindings
                    .iter()
                    .map(SecretBinding::name)
                    .collect::<Vec<_>>(),
            )
            .field("mismatch_action", &self.mismatch_action)
            .finish()
    }
}

#[derive(Clone, Copy)]
struct RequestScope<'a> {
    host: &'a str,
    method: Option<&'a str>,
    raw_path: &'a str,
}

impl SecretVault {
    /// Create an empty vault with no registered secrets.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            bindings: Vec::new(),
            placeholder_matcher: None,
            secret_matcher: None,
            scrub_entries: Vec::new(),
            mismatch_action: PlaceholderMismatchAction::RejectRequest,
        }
    }

    /// Start building a [`SecretVault`].
    #[must_use]
    pub fn builder() -> SecretVaultBuilder {
        SecretVaultBuilder::default()
    }

    /// Return the number of registered secret bindings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Return `true` if no secrets are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Return the configured [`PlaceholderMismatchAction`].
    #[must_use]
    pub const fn mismatch_action(&self) -> PlaceholderMismatchAction {
        self.mismatch_action
    }

    /// Return a map of `{ secret_name -> opaque_placeholder }` suitable for exporting into guest
    /// environment variables. Real credential values are NEVER included.
    #[must_use]
    pub fn guest_env(&self) -> BTreeMap<String, String> {
        self.bindings
            .iter()
            .map(|b| (b.name.clone(), b.placeholder.as_str().to_owned()))
            .collect()
    }

    /// Return `true` if any secret binding in this vault authorizes `target_host`.
    #[must_use]
    pub fn has_secrets_for_host(&self, target_host: &str) -> bool {
        if self.bindings.is_empty() {
            return false;
        }
        let normalized_host =
            normalize_host(target_host).unwrap_or_else(|_| target_host.to_ascii_lowercase());
        self.bindings
            .iter()
            .any(|binding| binding.allows_host(&normalized_host))
    }

    /// Validate an outbound HTTP request targeting `target_host` for placeholder scope violations
    /// without mutating the request or materializing any real secret values.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`], or
    /// [`SecretInjectionError::TargetDisallowed`] when a placeholder violates host, method/path
    /// scope, or component scope.
    pub fn validate_request(
        &self,
        target_host: &str,
        headers: &HeaderMap,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), SecretInjectionError> {
        self.validate_request_inner(target_host, None, headers, uri, body)
    }

    /// Validate an outbound HTTP request targeting `(target_host, method, uri)` for placeholder
    /// host, method, path prefix, and component scope violations without mutating the request.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`], or
    /// [`SecretInjectionError::TargetDisallowed`] when a placeholder violates authorization.
    pub fn validate_request_for_method(
        &self,
        target_host: &str,
        method: &str,
        headers: &HeaderMap,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), SecretInjectionError> {
        self.validate_request_inner(target_host, Some(method), headers, uri, body)
    }

    fn validate_request_inner(
        &self,
        target_host: &str,
        method: Option<&str>,
        headers: &HeaderMap,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), SecretInjectionError> {
        let Some(matcher) = &self.placeholder_matcher else {
            return Ok(());
        };

        let normalized_host =
            normalize_host(target_host).unwrap_or_else(|_| target_host.to_ascii_lowercase());
        let raw_path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let scope = RequestScope {
            host: &normalized_host,
            method,
            raw_path,
        };

        self.validate_headers(matcher, scope, headers)?;
        if let Some(pq) = uri.path_and_query() {
            self.validate_bytes(
                matcher,
                scope,
                RequestLocation::Query,
                pq.as_str().as_bytes(),
            )?;
        }
        self.validate_bytes(matcher, scope, RequestLocation::Body, body)?;
        Ok(())
    }

    /// Inspect an outbound HTTP request targeting `target_host`, enforce per-secret host/location
    /// authorization, and substitute authorized placeholders with real secrets in-flight.
    ///
    /// Performs two-phase validation and prepares all rewritten components before committing so a
    /// rejected or malformed request is never partially mutated with real secrets.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`],
    /// [`SecretInjectionError::TargetDisallowed`], or
    /// [`SecretInjectionError::InvalidRewrittenHttp`] if substituting a secret fails or violates
    /// scope.
    pub fn inject_request(
        &self,
        target_host: &str,
        headers: &mut HeaderMap,
        uri: &mut Uri,
        body: &mut Bytes,
    ) -> Result<InjectionReport, SecretInjectionError> {
        self.inject_request_inner(target_host, None, headers, uri, body)
    }

    /// Inspect an outbound HTTP request targeting `(target_host, method, uri)`, enforce per-secret
    /// host, HTTP method, URL path prefix, and component authorization, and substitute authorized
    /// placeholders with real secrets in-flight.
    ///
    /// # Errors
    /// Returns [`SecretInjectionError::HostMismatch`],
    /// [`SecretInjectionError::ScopeDenied`],
    /// [`SecretInjectionError::TargetDisallowed`], or
    /// [`SecretInjectionError::InvalidRewrittenHttp`].
    pub fn inject_request_for_method(
        &self,
        target_host: &str,
        method: &str,
        headers: &mut HeaderMap,
        uri: &mut Uri,
        body: &mut Bytes,
    ) -> Result<InjectionReport, SecretInjectionError> {
        self.inject_request_inner(target_host, Some(method), headers, uri, body)
    }

    fn inject_request_inner(
        &self,
        target_host: &str,
        method: Option<&str>,
        headers: &mut HeaderMap,
        uri: &mut Uri,
        body: &mut Bytes,
    ) -> Result<InjectionReport, SecretInjectionError> {
        let Some(matcher) = &self.placeholder_matcher else {
            return Ok(InjectionReport::default());
        };

        let normalized_host =
            normalize_host(target_host).unwrap_or_else(|_| target_host.to_ascii_lowercase());
        let raw_path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let scope = RequestScope {
            host: &normalized_host,
            method,
            raw_path,
        };

        // Phase 1: scan headers (including decoded Basic auth), URI path+query, and body.
        self.validate_headers(matcher, scope, headers)?;
        if let Some(pq) = uri.path_and_query() {
            self.validate_bytes(
                matcher,
                scope,
                RequestLocation::Query,
                pq.as_str().as_bytes(),
            )?;
        }
        self.validate_bytes(matcher, scope, RequestLocation::Body, body.as_ref())?;

        // Phase 2: prepare all authorized substitutions before mutating caller buffers.
        let mut injected = BTreeSet::new();
        let mut encoded_pairs = Vec::new();

        let new_headers = self.prepare_rewritten_headers(
            matcher,
            scope,
            headers,
            &mut injected,
            &mut encoded_pairs,
        )?;
        let new_uri = self.prepare_rewritten_uri(matcher, scope, uri, &mut injected)?;
        let new_body = self
            .replace_authorized(matcher, scope, RequestLocation::Body, body.as_ref())
            .map(|(rewritten, names)| {
                injected.extend(names);
                Bytes::from(rewritten)
            });

        // Commit mutations atomically now that all fallible steps have succeeded.
        if let Some(rebuilt) = new_headers {
            headers.clear();
            for (name, value) in rebuilt {
                headers.append(name, value);
            }
        }
        if let Some(updated_uri) = new_uri {
            *uri = updated_uri;
        }
        if let Some(updated_body) = new_body {
            *body = updated_body;
            update_content_length(headers, body.len());
        }

        Ok(InjectionReport {
            injected_secret_names: injected.into_iter().collect(),
            encoded_pairs,
        })
    }

    /// Scrub any registered real secret values from upstream HTTP response headers and body,
    /// replacing them with their opaque placeholders so real credentials cannot be echoed back
    /// into guest RAM.
    pub fn scrub_response(&self, headers: &mut HeaderMap, body: &mut Bytes) -> ScrubReport {
        self.scrub_response_with_report(&InjectionReport::default(), headers, body)
    }

    /// Scrub both raw registered real secrets AND any request-derived credential encodings (such
    /// as rewritten `Authorization: Basic <base64>` payloads from `report`) out of upstream
    /// response headers and body.
    pub fn scrub_response_with_report(
        &self,
        report: &InjectionReport,
        headers: &mut HeaderMap,
        body: &mut Bytes,
    ) -> ScrubReport {
        let Some(matcher) = &self.secret_matcher else {
            return ScrubReport::default();
        };

        let mut scrubbed_names = BTreeSet::new();
        let mut occurrences = 0usize;

        let encoded_matcher = build_encoded_scrub_matcher(&report.encoded_pairs);

        let mut rebuilt_headers: Option<Vec<(HeaderName, HeaderValue)>> = None;

        for (idx, (name, value)) in headers.iter().enumerate() {
            let mut current = Cow::Borrowed(value.as_bytes());
            let mut changed = false;

            if let Some(ref enc_matcher) = encoded_matcher
                && let Some((new_bytes, count)) = scrub_encoded_bytes(
                    enc_matcher,
                    &report.encoded_pairs,
                    &current,
                    &mut scrubbed_names,
                )
            {
                occurrences += count;
                current = Cow::Owned(new_bytes);
                changed = true;
            }

            if let Some((new_bytes, count)) =
                self.scrub_bytes(matcher, &current, &mut scrubbed_names)
            {
                occurrences += count;
                current = Cow::Owned(new_bytes);
                changed = true;
            }

            if let Some((prefix, decoded)) = decode_basic_auth_value(&current)
                && let Some((new_decoded, count)) =
                    self.scrub_bytes(matcher, &decoded, &mut scrubbed_names)
            {
                occurrences += count;
                current =
                    Cow::Owned(format!("{prefix}{}", BASE64_STD.encode(new_decoded)).into_bytes());
                changed = true;
            }

            if changed {
                let buf = rebuilt_headers.get_or_insert_with(|| {
                    let mut prefix = Vec::with_capacity(headers.len());
                    for (prev_name, prev_val) in headers.iter().take(idx) {
                        prefix.push((prev_name.clone(), prev_val.clone()));
                    }
                    prefix
                });
                // Fail closed if rewritten bytes cannot be represented as a HeaderValue: NEVER
                // fall back to returning the unscrubbed original header value.
                let hv = HeaderValue::from_bytes(&current)
                    .unwrap_or_else(|_| HeaderValue::from_static("[REDACTED]"));
                buf.push((name.clone(), hv));
            } else if let Some(buf) = rebuilt_headers.as_mut() {
                buf.push((name.clone(), value.clone()));
            }
        }

        if let Some(rebuilt) = rebuilt_headers {
            headers.clear();
            for (name, value) in rebuilt {
                headers.append(name, value);
            }
        }

        let mut current_body = Cow::Borrowed(body.as_ref());
        let mut body_changed = false;

        if let Some(ref enc_matcher) = encoded_matcher
            && let Some((new_body, count)) = scrub_encoded_bytes(
                enc_matcher,
                &report.encoded_pairs,
                &current_body,
                &mut scrubbed_names,
            )
        {
            occurrences += count;
            current_body = Cow::Owned(new_body);
            body_changed = true;
        }

        if let Some((new_body, count)) =
            self.scrub_bytes(matcher, &current_body, &mut scrubbed_names)
        {
            occurrences += count;
            current_body = Cow::Owned(new_body);
            body_changed = true;
        }

        if body_changed {
            *body = Bytes::from(current_body.into_owned());
            if headers.contains_key(CONTENT_LENGTH) {
                update_content_length(headers, body.len());
            }
        }

        ScrubReport {
            scrubbed_secret_names: scrubbed_names.into_iter().collect(),
            occurrences,
        }
    }

    /// Scrub any registered real secrets (and request-derived encoded credentials from `report`)
    /// out of an arbitrary diagnostic or error string before it reaches audit logs.
    #[must_use]
    pub fn scrub_text(&self, report: &InjectionReport, text: &str) -> String {
        let Some(matcher) = &self.secret_matcher else {
            return text.to_owned();
        };
        let mut scrubbed_names = BTreeSet::new();
        let mut current = Cow::Borrowed(text.as_bytes());

        if let Some(ref enc_matcher) = build_encoded_scrub_matcher(&report.encoded_pairs)
            && let Some((new_bytes, _)) = scrub_encoded_bytes(
                enc_matcher,
                &report.encoded_pairs,
                &current,
                &mut scrubbed_names,
            )
        {
            current = Cow::Owned(new_bytes);
        }

        if let Some((new_bytes, _)) = self.scrub_bytes(matcher, &current, &mut scrubbed_names) {
            current = Cow::Owned(new_bytes);
        }

        String::from_utf8_lossy(&current).into_owned()
    }

    fn validate_headers(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        headers: &HeaderMap,
    ) -> Result<(), SecretInjectionError> {
        for (name, value) in headers {
            let raw = value.as_bytes();
            self.validate_bytes(matcher, scope, RequestLocation::Headers, raw)?;
            if let Some((_, decoded)) = decode_basic_auth_header(name, raw) {
                self.validate_bytes(matcher, scope, RequestLocation::Headers, &decoded)?;
            }
        }
        Ok(())
    }

    fn validate_bytes(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        location: RequestLocation,
        haystack: &[u8],
    ) -> Result<(), SecretInjectionError> {
        for m in matcher.find_iter(haystack) {
            let binding = &self.bindings[m.pattern().as_usize()];
            if !binding.allows_host(scope.host) {
                if self.mismatch_action == PlaceholderMismatchAction::RejectRequest {
                    return Err(SecretInjectionError::HostMismatch {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                    });
                }
                continue;
            }
            // Secret method/path scope violations ALWAYS fail closed (403, never leave opaque or
            // pass placeholder through).
            if !binding.allowed_methods.is_empty() {
                let Some(raw_method) = scope.method else {
                    return Err(SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: String::new(),
                        path: sanitize_path_for_error(scope.raw_path),
                        reason: "HTTP method required for method-scoped secret",
                    });
                };
                let normalized_method =
                    normalize_and_validate_http_method(raw_method).map_err(|reason| {
                        SecretInjectionError::ScopeDenied {
                            secret_name: binding.name.clone(),
                            target_host: scope.host.to_owned(),
                            method: raw_method.to_owned(),
                            path: sanitize_path_for_error(scope.raw_path),
                            reason,
                        }
                    })?;
                if !binding
                    .allowed_methods
                    .iter()
                    .any(|m| m == &normalized_method)
                {
                    return Err(SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: normalized_method,
                        path: sanitize_path_for_error(scope.raw_path),
                        reason: "HTTP method not permitted by secret scope",
                    });
                }
            }
            if !binding.allowed_path_prefixes.is_empty() {
                let method_str = scope
                    .method
                    .and_then(|m| normalize_and_validate_http_method(m).ok())
                    .unwrap_or_default();
                let norm_path = normalize_http_path(scope.raw_path).map_err(|reason| {
                    SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: method_str.clone(),
                        path: sanitize_path_for_error(scope.raw_path),
                        reason,
                    }
                })?;
                if !binding
                    .allowed_path_prefixes
                    .iter()
                    .any(|prefix| path_matches_prefix(&norm_path, prefix))
                {
                    return Err(SecretInjectionError::ScopeDenied {
                        secret_name: binding.name.clone(),
                        target_host: scope.host.to_owned(),
                        method: method_str,
                        path: norm_path,
                        reason: "request path not permitted by secret scope",
                    });
                }
            }
            if !binding.targets.allows_location(location)
                && self.mismatch_action == PlaceholderMismatchAction::RejectRequest
            {
                return Err(SecretInjectionError::TargetDisallowed {
                    secret_name: binding.name.clone(),
                    location: location.as_str(),
                });
            }
        }
        Ok(())
    }

    fn prepare_rewritten_headers(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        headers: &HeaderMap,
        injected: &mut BTreeSet<String>,
        encoded_pairs: &mut Vec<EncodedScrubPair>,
    ) -> Result<Option<Vec<(HeaderName, HeaderValue)>>, SecretInjectionError> {
        let mut rebuilt: Option<Vec<(HeaderName, HeaderValue)>> = None;

        for (idx, (name, value)) in headers.iter().enumerate() {
            let raw = value.as_bytes();
            if let Some((prefix, decoded)) = decode_basic_auth_header(name, raw)
                && let Some((rewritten, names)) =
                    self.replace_authorized(matcher, scope, RequestLocation::Headers, &decoded)
            {
                let original_b64 = BASE64_STD.encode(&decoded);
                let real_b64 = BASE64_STD.encode(&rewritten);
                let encoded = format!("{prefix}{real_b64}");
                let hv = HeaderValue::from_str(&encoded).map_err(|_| {
                    SecretInjectionError::InvalidRewrittenHttp {
                        secret_name: names.first().cloned().unwrap_or_default(),
                        location: "header",
                    }
                })?;
                if let Some(first_name) = names.first() {
                    let unique_names: Vec<String> = names
                        .iter()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    if let Ok(encoded_real) = SecretValue::try_new(first_name, real_b64.clone()) {
                        encoded_pairs.push(EncodedScrubPair {
                            secret_names: unique_names.clone(),
                            encoded_real,
                            encoded_placeholder: original_b64.clone(),
                        });
                    }
                    let unpadded_real = real_b64.trim_end_matches('=');
                    if unpadded_real.len() < real_b64.len()
                        && let Ok(encoded_real) =
                            SecretValue::try_new(first_name, unpadded_real.to_owned())
                    {
                        encoded_pairs.push(EncodedScrubPair {
                            secret_names: unique_names,
                            encoded_real,
                            encoded_placeholder: original_b64.trim_end_matches('=').to_owned(),
                        });
                    }
                }
                injected.extend(names);
                let buf = rebuilt.get_or_insert_with(|| {
                    headers
                        .iter()
                        .take(idx)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
                buf.push((name.clone(), hv));
                continue;
            }

            if let Some((rewritten, names)) =
                self.replace_authorized(matcher, scope, RequestLocation::Headers, raw)
            {
                let hv = HeaderValue::from_bytes(&rewritten).map_err(|_| {
                    SecretInjectionError::InvalidRewrittenHttp {
                        secret_name: names.first().cloned().unwrap_or_default(),
                        location: "header",
                    }
                })?;
                injected.extend(names);
                let buf = rebuilt.get_or_insert_with(|| {
                    headers
                        .iter()
                        .take(idx)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
                buf.push((name.clone(), hv));
            } else if let Some(buf) = rebuilt.as_mut() {
                buf.push((name.clone(), value.clone()));
            }
        }

        Ok(rebuilt)
    }

    fn prepare_rewritten_uri(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        uri: &Uri,
        injected: &mut BTreeSet<String>,
    ) -> Result<Option<Uri>, SecretInjectionError> {
        let Some(pq) = uri.path_and_query() else {
            return Ok(None);
        };
        let Some((rewritten, names)) = self.replace_authorized(
            matcher,
            scope,
            RequestLocation::Query,
            pq.as_str().as_bytes(),
        ) else {
            return Ok(None);
        };

        let mut parts = uri.clone().into_parts();
        let new_pq = http::uri::PathAndQuery::try_from(rewritten).map_err(|_| {
            SecretInjectionError::InvalidRewrittenHttp {
                secret_name: names.first().cloned().unwrap_or_default(),
                location: "uri",
            }
        })?;
        parts.path_and_query = Some(new_pq);
        let updated =
            Uri::from_parts(parts).map_err(|_| SecretInjectionError::InvalidRewrittenHttp {
                secret_name: names.first().cloned().unwrap_or_default(),
                location: "uri",
            })?;
        injected.extend(names);
        Ok(Some(updated))
    }

    fn replace_authorized(
        &self,
        matcher: &AhoCorasick,
        scope: RequestScope<'_>,
        location: RequestLocation,
        input: &[u8],
    ) -> Option<(Vec<u8>, Vec<String>)> {
        let mut out: Option<Vec<u8>> = None;
        let mut last_end = 0usize;
        let mut used_names = Vec::new();

        for m in matcher.find_iter(input) {
            let binding = &self.bindings[m.pattern().as_usize()];
            if !binding.allows_host(scope.host)
                || !binding.allows_scope_opt(scope.method, scope.raw_path)
                || !binding.targets.allows_location(location)
            {
                continue;
            }
            let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len() + 32));
            buf.extend_from_slice(&input[last_end..m.start()]);
            buf.extend_from_slice(binding.secret.as_bytes());
            last_end = m.end();
            used_names.push(binding.name.clone());
        }

        out.map(|mut buf| {
            buf.extend_from_slice(&input[last_end..]);
            (buf, used_names)
        })
    }

    fn scrub_bytes(
        &self,
        matcher: &AhoCorasick,
        input: &[u8],
        scrubbed_names: &mut BTreeSet<String>,
    ) -> Option<(Vec<u8>, usize)> {
        let mut out: Option<Vec<u8>> = None;
        let mut last_end = 0usize;
        let mut count = 0usize;

        for m in matcher.find_iter(input) {
            let entry = &self.scrub_entries[m.pattern().as_usize()];
            let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
            buf.extend_from_slice(&input[last_end..m.start()]);
            buf.extend_from_slice(entry.placeholder.as_bytes());
            last_end = m.end();
            count += 1;
            scrubbed_names.insert(entry.secret_name.clone());
        }

        out.map(|mut buf| {
            buf.extend_from_slice(&input[last_end..]);
            (buf, count)
        })
    }
}

fn build_encoded_scrub_matcher(pairs: &[EncodedScrubPair]) -> Option<AhoCorasick> {
    if pairs.is_empty() {
        return None;
    }
    let patterns: Vec<&[u8]> = pairs.iter().map(|p| p.encoded_real.as_bytes()).collect();
    AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&patterns)
        .ok()
}

fn scrub_encoded_bytes(
    matcher: &AhoCorasick,
    pairs: &[EncodedScrubPair],
    input: &[u8],
    scrubbed_names: &mut BTreeSet<String>,
) -> Option<(Vec<u8>, usize)> {
    let mut out: Option<Vec<u8>> = None;
    let mut last_end = 0usize;
    let mut count = 0usize;

    for m in matcher.find_iter(input) {
        let pair = &pairs[m.pattern().as_usize()];
        let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
        buf.extend_from_slice(&input[last_end..m.start()]);
        buf.extend_from_slice(pair.encoded_placeholder.as_bytes());
        last_end = m.end();
        count += 1;
        for name in &pair.secret_names {
            scrubbed_names.insert(name.clone());
        }
    }

    out.map(|mut buf| {
        buf.extend_from_slice(&input[last_end..]);
        (buf, count)
    })
}

fn decode_basic_auth_header(name: &HeaderName, raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    if name != AUTHORIZATION {
        return None;
    }
    decode_basic_auth_value(raw)
}

fn decode_basic_auth_value(raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let s = std::str::from_utf8(raw).ok()?;
    let rest = if let Some(r) = s.strip_prefix("Basic ") {
        r
    } else if s.len() >= 6 && s[..6].eq_ignore_ascii_case("basic ") {
        &s[6..]
    } else {
        return None;
    };
    let trimmed = rest.trim();
    let decoded = BASE64_STD
        .decode(trimmed)
        .or_else(|_| BASE64_NO_PAD.decode(trimmed))
        .ok()?;
    Some(("Basic ", decoded))
}

fn percent_encode_rfc3986(input: &[u8], uppercase: bool) -> Vec<u8> {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(hex[usize::from(b >> 4)]);
            out.push(hex[usize::from(b & 0x0f)]);
        }
    }
    out
}

fn json_escape_secret(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'"' => out.extend_from_slice(br#"\""#),
            b'\\' => out.extend_from_slice(br#"\\"#),
            _ => out.push(b),
        }
    }
    out
}

fn update_content_length(headers: &mut HeaderMap, len: usize) {
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(CONTENT_LENGTH, val);
    }
}

/// Builder for [`SecretVault`].
#[derive(Debug, Default)]
pub struct SecretVaultBuilder {
    bindings: Vec<SecretBinding>,
    mismatch_action: PlaceholderMismatchAction,
}

impl SecretVaultBuilder {
    /// Add a [`SecretBinding`] to the vault.
    pub fn add_binding(&mut self, binding: SecretBinding) -> &mut Self {
        self.bindings.push(binding);
        self
    }

    /// Configure how mismatched placeholder scopes are handled.
    pub fn mismatch_action(&mut self, action: PlaceholderMismatchAction) -> &mut Self {
        self.mismatch_action = action;
        self
    }

    /// Validate all bindings and compile the Aho-Corasick substitution & scrubbing automatons.
    ///
    /// # Errors
    /// Returns [`SecretError`] on duplicate secret names, duplicate or overlapping placeholder
    /// tokens, or automaton compilation failure.
    pub fn build(self) -> Result<SecretVault, SecretError> {
        let mut seen_names = BTreeSet::new();
        for binding in &self.bindings {
            if !seen_names.insert(binding.name.as_str()) {
                return Err(SecretError::DuplicateName {
                    name: binding.name.clone(),
                });
            }
        }

        // Prevent duplicate or substring-overlapping placeholders.
        for (i, a) in self.bindings.iter().enumerate() {
            for b in self.bindings.iter().skip(i + 1) {
                let pa = a.placeholder.as_str();
                let pb = b.placeholder.as_str();
                if pa == pb {
                    return Err(SecretError::ConflictingPlaceholder {
                        name: b.name.clone(),
                        reason: "duplicate placeholder token",
                    });
                }
                if pa.contains(pb) || pb.contains(pa) {
                    return Err(SecretError::ConflictingPlaceholder {
                        name: b.name.clone(),
                        reason: "placeholder token overlaps as a substring of another placeholder",
                    });
                }
            }
        }

        if self.bindings.is_empty() {
            return Ok(SecretVault {
                bindings: Vec::new(),
                placeholder_matcher: None,
                secret_matcher: None,
                scrub_entries: Vec::new(),
                mismatch_action: self.mismatch_action,
            });
        }

        let placeholder_patterns: Vec<&[u8]> = self
            .bindings
            .iter()
            .map(|b| b.placeholder.as_str().as_bytes())
            .collect();
        let placeholder_matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&placeholder_patterns)
            .map_err(|e| SecretError::MatcherBuild(e.to_string()))?;

        // Index raw, RFC 3986 percent-encoded (upper/lower hex), and JSON-escaped secret forms
        // for response scrubbing so special-character credentials echoed in URLs or JSON are
        // still redacted.
        let mut secret_patterns: Vec<Vec<u8>> = Vec::new();
        let mut scrub_entries: Vec<ScrubEntry> = Vec::new();
        for binding in &self.bindings {
            let mut raw = binding.secret.as_bytes().to_vec();
            let candidates = [
                raw.clone(),
                percent_encode_rfc3986(&raw, true),
                percent_encode_rfc3986(&raw, false),
                json_escape_secret(&raw),
            ];
            raw.zeroize();
            for mut pattern in candidates {
                if !secret_patterns.contains(&pattern) {
                    secret_patterns.push(pattern);
                    scrub_entries.push(ScrubEntry {
                        secret_name: binding.name.clone(),
                        placeholder: binding.placeholder.as_str().to_owned(),
                    });
                } else {
                    pattern.zeroize();
                }
            }
        }

        let secret_matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&secret_patterns)
            .map_err(|e| SecretError::MatcherBuild(e.to_string()))?;

        // Zeroize temporary pattern copies before returning.
        for pat in &mut secret_patterns {
            pat.zeroize();
        }

        Ok(SecretVault {
            bindings: self.bindings,
            placeholder_matcher: Some(placeholder_matcher),
            secret_matcher: Some(secret_matcher),
            scrub_entries,
            mismatch_action: self.mismatch_action,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vault(
        action: PlaceholderMismatchAction,
    ) -> (SecretVault, PlaceholderToken, PlaceholderToken) {
        let openai_ph = PlaceholderToken::generate();
        let github_ph = PlaceholderToken::generate();

        let openai = SecretBinding::try_new(
            "OPENAI_API_KEY",
            openai_ph.clone(),
            SecretValue::try_new("OPENAI_API_KEY", "sk-live-super-secret-openai-987654321")
                .expect("valid secret"),
            vec!["api.openai.com".parse().expect("valid host")],
            InjectionTargets::headers_only(),
        )
        .expect("valid binding");

        let github = SecretBinding::try_new(
            "GITHUB_TOKEN",
            github_ph.clone(),
            SecretValue::try_new("GITHUB_TOKEN", "ghp_realTokenValue0123456789")
                .expect("valid secret"),
            vec![
                "github.com".parse().expect("valid host"),
                "*.github.com".parse().expect("valid wildcard"),
            ],
            InjectionTargets::headers_and_body(),
        )
        .expect("valid binding");

        let mut builder = SecretVault::builder();
        builder
            .add_binding(openai)
            .add_binding(github)
            .mismatch_action(action);
        let vault = builder.build().expect("valid vault");
        (vault, openai_ph, github_ph)
    }

    #[test]
    fn secret_value_debug_is_redacted_and_guest_env_never_contains_real_secret() {
        let (vault, openai_ph, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);
        let secret = SecretValue::try_new("KEY", "sk-super-secret-value").expect("valid secret");
        let debug_str = format!("{secret:?}");
        assert!(!debug_str.contains("sk-super-secret-value"));
        assert!(debug_str.contains("REDACTED"));

        let vault_debug = format!("{vault:?}");
        assert!(!vault_debug.contains("sk-live-super-secret"));
        assert!(!vault_debug.contains("ghp_realTokenValue"));

        let env = vault.guest_env();
        assert_eq!(env.get("OPENAI_API_KEY"), Some(&openai_ph.to_string()));
        assert!(!env.values().any(|v| v.contains("sk-live")));
    }

    #[test]
    fn injects_bearer_and_basic_auth_on_allowed_host_only() {
        let (vault, openai_ph, github_ph) = sample_vault(PlaceholderMismatchAction::RejectRequest);

        // Authorized Bearer header on api.openai.com
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {openai_ph}")).expect("valid header"),
        );
        let mut uri: Uri = "/v1/responses".parse().expect("valid uri");
        let mut body = Bytes::from_static(b"{}");

        let report = vault
            .inject_request("API.OPENAI.COM.", &mut headers, &mut uri, &mut body)
            .expect("allowed host should inject");
        assert_eq!(report.injected_secret_names, vec!["OPENAI_API_KEY"]);
        assert_eq!(
            headers.get(AUTHORIZATION).expect("auth header"),
            "Bearer sk-live-super-secret-openai-987654321"
        );

        // Authorized Basic auth (Git HTTPS) on github.com
        let mut git_headers = HeaderMap::new();
        let basic_payload = BASE64_STD.encode(format!("x-access-token:{github_ph}"));
        git_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic_payload}")).expect("valid header"),
        );
        let mut git_uri: Uri = "/org/repo.git/info/refs".parse().expect("valid uri");
        let mut git_body = Bytes::new();

        let git_report = vault
            .inject_request("github.com", &mut git_headers, &mut git_uri, &mut git_body)
            .expect("github.com should inject Basic auth");
        assert_eq!(git_report.injected_secret_names, vec!["GITHUB_TOKEN"]);
        let expected_basic = format!(
            "Basic {}",
            BASE64_STD.encode("x-access-token:ghp_realTokenValue0123456789")
        );
        assert_eq!(
            git_headers.get(AUTHORIZATION).expect("auth header"),
            expected_basic.as_str()
        );
    }

    #[test]
    fn blocks_cross_host_exfiltration_in_header_basic_query_and_body() {
        let (vault, openai_ph, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);

        // Attempt 1: send OPENAI_API_KEY placeholder to github.com in header
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {openai_ph}")).expect("valid header"),
        );
        let mut uri: Uri = "/steal".parse().expect("valid uri");
        let mut body = Bytes::new();
        let err = vault
            .inject_request("github.com", &mut headers, &mut uri, &mut body)
            .expect_err("cross-host header exfil must be rejected");
        assert!(matches!(err, SecretInjectionError::HostMismatch { .. }));
        // Original header was not mutated.
        assert_eq!(
            headers.get(AUTHORIZATION).expect("header"),
            &format!("Bearer {openai_ph}")
        );

        // Attempt 2: hide OPENAI_API_KEY placeholder in Basic auth sent to evil.com
        let mut basic_headers = HeaderMap::new();
        let b64 = BASE64_STD.encode(format!("user:{openai_ph}"));
        basic_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {b64}")).expect("valid header"),
        );
        let err = vault
            .inject_request("evil.com", &mut basic_headers, &mut uri, &mut body)
            .expect_err("cross-host Basic auth exfil must be rejected");
        assert!(matches!(err, SecretInjectionError::HostMismatch { .. }));

        // Attempt 3: hide placeholder in request body to evil.com
        let mut empty_headers = HeaderMap::new();
        let mut exfil_body = Bytes::from(format!(r#"{{"leak":"{openai_ph}"}}"#));
        let err = vault
            .inject_request("evil.com", &mut empty_headers, &mut uri, &mut exfil_body)
            .expect_err("cross-host body exfil must be rejected");
        assert!(matches!(err, SecretInjectionError::HostMismatch { .. }));

        // Attempt 4: send OPENAI_API_KEY placeholder in body to api.openai.com (headers_only!)
        let mut body_on_openai = Bytes::from(format!(r#"{{"key":"{openai_ph}"}}"#));
        let err = vault
            .inject_request(
                "api.openai.com",
                &mut empty_headers,
                &mut uri,
                &mut body_on_openai,
            )
            .expect_err("body target disallowed for headers_only secret");
        assert!(matches!(
            err,
            SecretInjectionError::TargetDisallowed {
                location: "body",
                ..
            }
        ));
    }

    #[test]
    fn response_scrubbing_replaces_echoed_real_secrets_with_placeholders() {
        let (vault, openai_ph, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            "x-echo-auth",
            HeaderValue::from_static("Bearer sk-live-super-secret-openai-987654321"),
        );
        resp_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("60"));

        let mut resp_body =
            Bytes::from_static(b"{\"echo\":\"sk-live-super-secret-openai-987654321\"}");
        let report = vault.scrub_response(&mut resp_headers, &mut resp_body);

        assert_eq!(report.scrubbed_secret_names, vec!["OPENAI_API_KEY"]);
        assert_eq!(report.occurrences, 2);

        let body_str = std::str::from_utf8(&resp_body).expect("utf8");
        assert!(!body_str.contains("sk-live-super-secret-openai-987654321"));
        assert!(body_str.contains(openai_ph.as_str()));

        let hdr_str = resp_headers
            .get("x-echo-auth")
            .expect("header")
            .to_str()
            .expect("str");
        assert!(!hdr_str.contains("sk-live-super-secret-openai-987654321"));
        assert!(hdr_str.contains(openai_ph.as_str()));

        assert_eq!(
            resp_headers.get(CONTENT_LENGTH).expect("content-length"),
            resp_body.len().to_string().as_str()
        );
    }

    #[test]
    fn rejects_overlapping_placeholders() {
        let a = SecretBinding::try_new(
            "A",
            PlaceholderToken::try_new("pumice_tok_1234").expect("valid"),
            SecretValue::try_new("A", "secret_a").expect("valid"),
            vec!["api.example.com".parse().expect("valid")],
            InjectionTargets::headers_only(),
        )
        .expect("valid");
        let b = SecretBinding::try_new(
            "B",
            PlaceholderToken::try_new("pumice_tok_123456").expect("valid"),
            SecretValue::try_new("B", "secret_b").expect("valid"),
            vec!["api.example.com".parse().expect("valid")],
            InjectionTargets::headers_only(),
        )
        .expect("valid");

        let mut builder = SecretVault::builder();
        builder.add_binding(a).add_binding(b);
        assert!(matches!(
            builder.build(),
            Err(SecretError::ConflictingPlaceholder { .. })
        ));
    }

    #[test]
    fn scrub_text_redacts_raw_and_encoded_secrets_in_errors() {
        let (vault, openai_ph, github_ph) = sample_vault(PlaceholderMismatchAction::RejectRequest);

        let mut git_headers = HeaderMap::new();
        let guest_basic = BASE64_STD.encode(format!("x-access-token:{github_ph}"));
        let real_basic = BASE64_STD.encode("x-access-token:ghp_realTokenValue0123456789");
        git_headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {guest_basic}")).expect("hdr"),
        );
        let mut git_uri: Uri = "/org/repo".parse().expect("uri");
        let mut git_body = Bytes::new();
        let report = vault
            .inject_request("github.com", &mut git_headers, &mut git_uri, &mut git_body)
            .expect("inject");

        let raw_err = format!(
            "upstream rejected Bearer sk-live-super-secret-openai-987654321 and Basic {real_basic}"
        );
        let scrubbed = vault.scrub_text(&report, &raw_err);
        assert!(!scrubbed.contains("sk-live-super-secret-openai-987654321"));
        assert!(!scrubbed.contains(&real_basic));
        assert!(scrubbed.contains(openai_ph.as_str()));
        assert!(scrubbed.contains(&guest_basic));
    }

    #[test]
    fn has_secrets_for_host_distinguishes_bound_and_unbound_hosts() {
        let empty = SecretVault::empty();
        assert!(!empty.has_secrets_for_host("api.openai.com"));

        let (vault, _, _) = sample_vault(PlaceholderMismatchAction::RejectRequest);
        assert!(vault.has_secrets_for_host("api.openai.com"));
        assert!(vault.has_secrets_for_host("API.OPENAI.COM."));
        assert!(!vault.has_secrets_for_host("cdn.example.com"));
    }

    #[test]
    fn prop_scrub_response_zero_leakage_across_overlapping_and_encoded_secrets() {
        const ALPHABET: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_/+?&=\"\\:%!";
        let mut seed: u64 = 0xA24B_AED4_963E_E407;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for case_idx in 0..150usize {
            let num_secrets = 1 + usize::try_from(next_u64() % 3).unwrap_or(0);
            let mut raw_secrets: Vec<String> = Vec::with_capacity(num_secrets);
            let mut placeholders: Vec<PlaceholderToken> = Vec::with_capacity(num_secrets);
            let mut builder = SecretVault::builder();

            let base_len = 10 + usize::try_from(next_u64() % 10).unwrap_or(0);
            let alpha_len = u64::try_from(ALPHABET.len()).unwrap_or(1);
            let base: String = (0..base_len)
                .map(|_| ALPHABET[usize::try_from(next_u64() % alpha_len).unwrap_or(0)] as char)
                .collect();

            for idx in 0..num_secrets {
                let name = format!("SEC_{case_idx}_{idx}");
                // Mix distinct and prefix-overlapping secrets (`base` vs `base + suffix`).
                let val = if idx == 1 && (next_u64() & 1) == 0 {
                    format!("{base}_ext_{}", next_u64() % 1000)
                } else if idx == 0 {
                    base.clone()
                } else {
                    let s_len = 10 + usize::try_from(next_u64() % 12).unwrap_or(0);
                    (0..s_len)
                        .map(|_| {
                            ALPHABET[usize::try_from(next_u64() % alpha_len).unwrap_or(0)] as char
                        })
                        .collect()
                };
                if raw_secrets.contains(&val) {
                    continue;
                }
                let ph = PlaceholderToken::generate();
                let binding = SecretBinding::try_new(
                    &name,
                    ph.clone(),
                    SecretValue::try_new(&name, val.clone()).expect("valid generated secret"),
                    vec!["api.example.com".parse().expect("valid host")],
                    InjectionTargets::headers_and_body(),
                )
                .expect("valid binding");
                builder.add_binding(binding);
                raw_secrets.push(val);
                placeholders.push(ph);
            }

            let vault = builder.build().expect("vault build");
            let first_ph = &placeholders[0];
            let basic_guest = BASE64_STD.encode(format!("user:{first_ph}"));
            let mut req_headers = HeaderMap::new();
            req_headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Basic {basic_guest}")).expect("auth header"),
            );
            let mut req_uri: Uri = "/v1/echo".parse().expect("uri");
            let mut req_body = Bytes::new();
            let report = vault
                .inject_request(
                    "api.example.com",
                    &mut req_headers,
                    &mut req_uri,
                    &mut req_body,
                )
                .expect("inject_request");

            let mut resp_headers = HeaderMap::new();
            let mut body_parts = Vec::new();
            for (idx, raw) in raw_secrets.iter().enumerate() {
                let pct_upper =
                    String::from_utf8_lossy(&percent_encode_rfc3986(raw.as_bytes(), true))
                        .into_owned();
                let json_esc =
                    String::from_utf8_lossy(&json_escape_secret(raw.as_bytes())).into_owned();
                let raw_basic = BASE64_STD.encode(format!("user:{raw}"));
                if let Ok(hv) = HeaderValue::from_str(&format!("bearer {raw} pct={pct_upper}")) {
                    resp_headers.insert(
                        HeaderName::from_bytes(format!("x-echo-{idx}").as_bytes()).unwrap(),
                        hv,
                    );
                }
                if idx == 0 {
                    resp_headers.insert(
                        AUTHORIZATION,
                        HeaderValue::from_str(&format!("Basic {raw_basic}")).unwrap(),
                    );
                }
                body_parts.push(format!(
                    "raw={raw}|pct={pct_upper}|json={json_esc}|basic={raw_basic}"
                ));
            }
            for pair in &report.encoded_pairs {
                body_parts.push(format!(
                    "pair={}",
                    String::from_utf8_lossy(pair.encoded_real.as_bytes())
                ));
            }

            let mut resp_body = Bytes::from(body_parts.join("\n"));
            let _scrub =
                vault.scrub_response_with_report(&report, &mut resp_headers, &mut resp_body);

            let resp_body_bytes = resp_body.as_ref();
            for raw in &raw_secrets {
                let pct_upper = percent_encode_rfc3986(raw.as_bytes(), true);
                let pct_lower = percent_encode_rfc3986(raw.as_bytes(), false);
                let json_esc = json_escape_secret(raw.as_bytes());
                assert!(
                    !resp_body_bytes
                        .windows(raw.len())
                        .any(|w| w == raw.as_bytes()),
                    "case {case_idx}: raw secret leaked in response body"
                );
                assert!(
                    !resp_body_bytes
                        .windows(pct_upper.len())
                        .any(|w| w == pct_upper.as_slice()),
                    "case {case_idx}: percent-upper secret leaked in response body"
                );
                assert!(
                    !resp_body_bytes
                        .windows(pct_lower.len())
                        .any(|w| w == pct_lower.as_slice()),
                    "case {case_idx}: percent-lower secret leaked in response body"
                );
                assert!(
                    !resp_body_bytes
                        .windows(json_esc.len())
                        .any(|w| w == json_esc.as_slice()),
                    "case {case_idx}: json-escaped secret leaked in response body"
                );
                for (hdr_name, hdr_val) in &resp_headers {
                    let hb = hdr_val.as_bytes();
                    assert!(
                        !hb.windows(raw.len()).any(|w| w == raw.as_bytes()),
                        "case {case_idx}: raw secret leaked in header {hdr_name}"
                    );
                    if let Some((_, decoded)) = decode_basic_auth_value(hb) {
                        assert!(
                            !decoded.windows(raw.len()).any(|w| w == raw.as_bytes()),
                            "case {case_idx}: basic-auth decoded secret leaked in header {hdr_name}"
                        );
                    }
                }
            }
            for pair in &report.encoded_pairs {
                let encoded_bytes = pair.encoded_real.as_bytes();
                assert!(
                    !resp_body_bytes
                        .windows(encoded_bytes.len())
                        .any(|w| w == encoded_bytes),
                    "case {case_idx}: encoded secret pair leaked in response body"
                );
                for (hdr_name, hdr_val) in &resp_headers {
                    assert!(
                        !hdr_val
                            .as_bytes()
                            .windows(encoded_bytes.len())
                            .any(|w| w == encoded_bytes),
                        "case {case_idx}: encoded secret pair leaked in header {hdr_name}"
                    );
                }
            }
        }
    }

    #[test]
    fn scoped_secret_enforces_allowed_methods_and_path_prefixes_even_under_leave_opaque() {
        let gh_ph = PlaceholderToken::generate();
        let real_gh = "ghp_scopedSecretToken987654321";

        let scoped_binding = SecretBinding::try_new_scoped(
            "GITHUB_TOKEN",
            gh_ph.clone(),
            SecretValue::try_new("GITHUB_TOKEN", real_gh).expect("valid secret"),
            vec!["api.github.com".parse().expect("valid host")],
            InjectionTargets::headers_only(),
            vec!["get".into(), "head".into()],
            vec!["/repos/myorg".into()],
        )
        .expect("valid scoped binding");
        assert_eq!(scoped_binding.allowed_methods(), &["GET", "HEAD"]);
        assert_eq!(scoped_binding.allowed_path_prefixes(), &["/repos/myorg"]);

        // Invalid scope is rejected.
        assert!(matches!(
            SecretBinding::try_new_scoped(
                "BAD",
                PlaceholderToken::generate(),
                SecretValue::try_new("BAD", "val-12345678").expect("secret"),
                vec!["api.github.com".parse().expect("host")],
                InjectionTargets::headers_only(),
                vec!["GET".into()],
                vec!["repos/myorg".into()],
            ),
            Err(SecretError::InvalidScope { .. })
        ));

        for action in [
            PlaceholderMismatchAction::RejectRequest,
            PlaceholderMismatchAction::LeaveOpaque,
        ] {
            let mut builder = SecretVault::builder();
            builder
                .add_binding(scoped_binding.clone())
                .mismatch_action(action);
            let vault = builder.build().expect("vault");

            // Matching GET /repos/myorg/pulls?state=open -> injects real secret.
            let mut headers = HeaderMap::new();
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
            );
            let mut uri: Uri = "/repos/myorg/pulls?state=open".parse().expect("uri");
            let mut body = Bytes::new();
            let report = vault
                .inject_request_for_method(
                    "api.github.com",
                    "GET",
                    &mut headers,
                    &mut uri,
                    &mut body,
                )
                .expect("matching method and path should inject");
            assert_eq!(report.injected_secret_names, vec!["GITHUB_TOKEN"]);
            assert_eq!(
                headers.get(AUTHORIZATION).expect("auth"),
                &format!("Bearer {real_gh}")
            );

            // Disallowed method POST /repos/myorg/issues -> ScopeDenied (never leaks or passes through!).
            let mut post_headers = HeaderMap::new();
            post_headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
            );
            let mut post_uri: Uri = "/repos/myorg/issues".parse().expect("uri");
            let mut post_body = Bytes::new();
            let err = vault
                .inject_request_for_method(
                    "api.github.com",
                    "POST",
                    &mut post_headers,
                    &mut post_uri,
                    &mut post_body,
                )
                .expect_err("disallowed method must be rejected");
            assert!(matches!(err, SecretInjectionError::ScopeDenied { .. }));
            assert_eq!(
                post_headers.get(AUTHORIZATION).expect("hdr"),
                &format!("Bearer {gh_ph}")
            );

            // Disallowed path GET /repos/myorg-evil or traversal /repos/myorg/../other -> ScopeDenied.
            for bad_path in ["/repos/myorg-evil", "/repos/myorg/../other", "/user"] {
                let mut bad_headers = HeaderMap::new();
                bad_headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
                );
                let mut bad_uri: Uri = bad_path.parse().expect("uri");
                let mut bad_body = Bytes::new();
                let err = vault
                    .inject_request_for_method(
                        "api.github.com",
                        "GET",
                        &mut bad_headers,
                        &mut bad_uri,
                        &mut bad_body,
                    )
                    .expect_err("disallowed path must be rejected");
                assert!(matches!(err, SecretInjectionError::ScopeDenied { .. }));
            }
        }
    }
}

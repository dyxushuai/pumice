import { resolve } from "node:path";
import { InvalidArgumentError } from "./errors.js";
import {
  type CopyArchiveFormat,
  CopyFormat,
  type NetworkConfig,
  type PersistentDiskConfig,
  ProxyUpstreamTlsMode,
  type SecretPlaceholderConfig,
  type WorkspaceConfig,
} from "./types.js";

export const RESERVED_PROXY_ENV_NAMES: ReadonlySet<string> = new Set([
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
]);

const FORBIDDEN_SECRET_FIELDS = ["secret_value", "raw_secret", "plaintext_secret"] as const;

const INLINE_CREDENTIAL_PREFIXES = [
  "sk-",
  "ghp_",
  "gho_",
  "github_pat_",
  "xoxb-",
  "xoxp-",
  "AIza",
] as const;

function failValidation(message: string): never {
  throw new InvalidArgumentError(message, { code: "INVALID_ARGUMENT", httpStatus: 0 });
}

function assertNonEmptyStringArray(value: unknown, fieldName: string): string[] {
  if (!Array.isArray(value)) {
    failValidation(`${fieldName} must be an array of host strings, not a bare string`);
  }
  const out: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || entry.trim().length === 0) {
      failValidation(`${fieldName} must not contain empty entries`);
    }
    out.push(entry);
  }
  return out;
}

export function assertNonEmptyIdentifier(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    failValidation(`${fieldName} must not be empty`);
  }
  return value;
}

export function resolveNonEmptyHostPath(pathValue: string, fieldName = "host_path"): string {
  if (typeof pathValue !== "string" || pathValue.trim().length === 0) {
    failValidation(`${fieldName} must not be empty`);
  }
  return resolve(pathValue);
}

function assertNoInlineSecretLeak(secret: SecretPlaceholderConfig): void {
  const record = secret as unknown as Record<string, unknown>;
  for (const key of FORBIDDEN_SECRET_FIELDS) {
    if (Object.hasOwn(record, key) && record[key] !== undefined) {
      failValidation(
        `SecretPlaceholderConfig must not include plaintext ${key}; use host_env_var or host_file_path`,
      );
    }
  }
}

function assertSafeHostEnvVar(hostEnvVar: string, secretName: string): void {
  if (hostEnvVar.includes("=")) {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secretName)} host_env_var must be an env var name, not an inline KEY=VALUE credential`,
    );
  }
  if (/[\s\0]/.test(hostEnvVar)) {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secretName)} host_env_var must not contain whitespace or control characters`,
    );
  }
  for (const prefix of INLINE_CREDENTIAL_PREFIXES) {
    if (hostEnvVar.startsWith(prefix)) {
      failValidation(
        `SecretPlaceholderConfig ${JSON.stringify(secretName)} host_env_var looks like an inline credential (${prefix}*); pass the host env var name instead`,
      );
    }
  }
}

export function validateSecretPlaceholder(
  secret: SecretPlaceholderConfig,
): SecretPlaceholderConfig {
  if (!secret || typeof secret !== "object") {
    failValidation("SecretPlaceholderConfig must be an object");
  }
  assertNoInlineSecretLeak(secret);

  if (typeof secret.name !== "string" || secret.name.trim().length === 0) {
    failValidation("SecretPlaceholderConfig.name must not be empty");
  }
  if (RESERVED_PROXY_ENV_NAMES.has(secret.name.toUpperCase())) {
    failValidation(
      `SecretPlaceholderConfig.name ${JSON.stringify(secret.name)} conflicts with reserved proxy env var`,
    );
  }
  const allowedHosts = assertNonEmptyStringArray(
    secret.allowed_hosts,
    "SecretPlaceholderConfig.allowed_hosts",
  );
  if (allowedHosts.length === 0) {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secret.name)} must declare at least one non-empty allowed_hosts entry`,
    );
  }

  const rawEnvVar = secret.host_env_var ?? "";
  const rawFilePath = secret.host_file_path ?? "";
  if (typeof rawEnvVar !== "string" || typeof rawFilePath !== "string") {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secret.name)} host_env_var and host_file_path must be strings`,
    );
  }
  const hasEnv = rawEnvVar.trim().length > 0;
  const hasFile = rawFilePath.trim().length > 0;
  if ((rawEnvVar.length > 0 && !hasEnv) || (rawFilePath.length > 0 && !hasFile)) {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secret.name)} host_env_var / host_file_path must not be whitespace`,
    );
  }
  if (hasEnv === hasFile) {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secret.name)} must specify exactly one of host_env_var or host_file_path`,
    );
  }

  if (hasEnv) {
    assertSafeHostEnvVar(rawEnvVar, secret.name);
  }
  if (hasFile && /[\r\n\0]/.test(rawFilePath)) {
    failValidation(
      `SecretPlaceholderConfig ${JSON.stringify(secret.name)} host_file_path must not contain newlines or null bytes`,
    );
  }

  if (secret.placeholder !== undefined) {
    if (typeof secret.placeholder !== "string") {
      failValidation(
        `SecretPlaceholderConfig ${JSON.stringify(secret.name)} placeholder must be a string`,
      );
    }
    if (secret.placeholder.length > 0 && secret.placeholder.trim().length === 0) {
      failValidation(
        `SecretPlaceholderConfig ${JSON.stringify(secret.name)} placeholder must not be whitespace-only`,
      );
    }
  }

  const normalized: SecretPlaceholderConfig = {
    name: secret.name,
    allowed_hosts: allowedHosts,
    ...(hasEnv ? { host_env_var: rawEnvVar } : {}),
    ...(hasFile ? { host_file_path: resolve(rawFilePath) } : {}),
    ...(secret.placeholder !== undefined && secret.placeholder.length > 0
      ? { placeholder: secret.placeholder }
      : {}),
    ...(secret.inject_query !== undefined ? { inject_query: secret.inject_query } : {}),
    ...(secret.inject_body !== undefined ? { inject_body: secret.inject_body } : {}),
  };

  return normalized;
}

export function validateSecretsList(
  secrets: readonly SecretPlaceholderConfig[],
): SecretPlaceholderConfig[] {
  if (!Array.isArray(secrets)) {
    failValidation("secrets must be an array of SecretPlaceholderConfig");
  }
  const seen = new Set<string>();
  const normalized: SecretPlaceholderConfig[] = [];
  for (const secret of secrets) {
    const valid = validateSecretPlaceholder(secret);
    if (seen.has(valid.name)) {
      failValidation(`duplicate secret placeholder name ${JSON.stringify(valid.name)}`);
    }
    seen.add(valid.name);
    normalized.push(valid);
  }
  return normalized;
}

export function validateNetworkConfig(network: NetworkConfig): NetworkConfig {
  if (!network || typeof network !== "object") {
    failValidation("NetworkConfig must be an object");
  }
  const enabled = network.enabled ?? true;
  if (typeof enabled !== "boolean") {
    failValidation("NetworkConfig.enabled must be a boolean");
  }

  const allowedHosts =
    network.allowed_hosts !== undefined
      ? assertNonEmptyStringArray(network.allowed_hosts, "NetworkConfig.allowed_hosts")
      : [];
  const upstreamTlsHosts =
    network.upstream_tls_hosts !== undefined
      ? assertNonEmptyStringArray(network.upstream_tls_hosts, "NetworkConfig.upstream_tls_hosts")
      : [];
  const mitmHosts =
    network.mitm_hosts !== undefined
      ? assertNonEmptyStringArray(network.mitm_hosts, "NetworkConfig.mitm_hosts")
      : [];

  const upstreamTlsMode = network.upstream_tls_mode ?? ProxyUpstreamTlsMode.UNSPECIFIED;
  const validTlsModes: ReadonlySet<string> = new Set(Object.values(ProxyUpstreamTlsMode));
  if (typeof upstreamTlsMode !== "string" || !validTlsModes.has(upstreamTlsMode)) {
    failValidation("NetworkConfig.upstream_tls_mode must be a valid ProxyUpstreamTlsMode");
  }

  if (
    network.mitm_ca_guest_path !== undefined &&
    network.mitm_ca_guest_path.length > 0 &&
    network.mitm_ca_guest_path.trim().length === 0
  ) {
    failValidation("NetworkConfig.mitm_ca_guest_path must not be whitespace");
  }

  const secrets = network.secrets !== undefined ? validateSecretsList(network.secrets) : [];
  const denyConnect = network.deny_connect ?? false;
  const enableMitm = network.enable_mitm ?? false;
  const mitmCaGuestPath = network.mitm_ca_guest_path ?? "";

  if (
    !enabled &&
    (allowedHosts.length > 0 ||
      secrets.length > 0 ||
      denyConnect ||
      upstreamTlsMode !== ProxyUpstreamTlsMode.UNSPECIFIED ||
      upstreamTlsHosts.length > 0 ||
      enableMitm ||
      mitmHosts.length > 0 ||
      mitmCaGuestPath.length > 0)
  ) {
    failValidation(
      "NetworkConfig.enabled must be true when proxy rules, secrets, TLS, or MITM options are set",
    );
  }

  return {
    enabled,
    ...(allowedHosts.length > 0 ? { allowed_hosts: allowedHosts } : {}),
    ...(secrets.length > 0 ? { secrets } : {}),
    ...(network.deny_connect !== undefined ? { deny_connect: denyConnect } : {}),
    ...(network.upstream_tls_mode !== undefined ? { upstream_tls_mode: upstreamTlsMode } : {}),
    ...(upstreamTlsHosts.length > 0 ? { upstream_tls_hosts: upstreamTlsHosts } : {}),
    ...(network.enable_mitm !== undefined ? { enable_mitm: enableMitm } : {}),
    ...(mitmHosts.length > 0 ? { mitm_hosts: mitmHosts } : {}),
    ...(mitmCaGuestPath.length > 0 ? { mitm_ca_guest_path: mitmCaGuestPath } : {}),
  };
}

export function validateEnvAgainstSecrets(
  env: Record<string, string> | undefined,
  secretNames: readonly string[],
): void {
  if (!env || secretNames.length === 0) {
    return;
  }
  for (const secretName of secretNames) {
    if (Object.hasOwn(env, secretName)) {
      failValidation(
        `env var ${JSON.stringify(secretName)} conflicts with declared secret placeholder; remove it from sandbox env so real credentials never enter the guest`,
      );
    }
  }
}

export function validateSandboxEnv(
  env: Record<string, string> | undefined,
  options: { hasNetwork?: boolean; secretNames?: readonly string[] } = {},
): void {
  if (!env) {
    return;
  }
  if (options.secretNames && options.secretNames.length > 0) {
    validateEnvAgainstSecrets(env, options.secretNames);
  }
  if (options.hasNetwork) {
    for (const key of Object.keys(env)) {
      if (RESERVED_PROXY_ENV_NAMES.has(key.toUpperCase())) {
        failValidation(
          `env var ${JSON.stringify(key)} conflicts with reserved proxy env var managed by pumiced`,
        );
      }
    }
  }
}

export function resolveNetworkConfig(
  network: NetworkConfig | undefined,
  secretPlaceholders: readonly SecretPlaceholderConfig[] | undefined,
  env?: Record<string, string>,
): NetworkConfig | undefined {
  const extraSecrets = secretPlaceholders ? validateSecretsList(secretPlaceholders) : [];

  let effective: NetworkConfig | undefined;
  if (network === undefined && extraSecrets.length === 0) {
    effective = undefined;
  } else if (network === undefined) {
    effective = validateNetworkConfig({ enabled: true, secrets: extraSecrets });
  } else if (extraSecrets.length > 0) {
    if (network.enabled === false) {
      failValidation("NetworkConfig.enabled must be true when secret_placeholders are provided");
    }
    effective = validateNetworkConfig({
      ...network,
      secrets: [...(network.secrets ?? []), ...extraSecrets],
    });
  } else {
    effective = validateNetworkConfig(network);
  }

  const secretNames = effective?.secrets?.map((s) => s.name) ?? [];
  validateSandboxEnv(env, {
    hasNetwork: effective?.enabled === true,
    secretNames,
  });

  return effective;
}

export function validateWorkspaceConfig(workspace: WorkspaceConfig): WorkspaceConfig {
  if (!workspace || typeof workspace !== "object") {
    failValidation("WorkspaceConfig must be an object");
  }
  const branch = workspace.branch ?? "";
  const rawRepo = workspace.host_repo_path ?? "";
  const hasBranch = branch.trim().length > 0;
  const hasRepo = rawRepo.trim().length > 0;
  if ((branch.length > 0 && !hasBranch) || (rawRepo.length > 0 && !hasRepo)) {
    failValidation("WorkspaceConfig.branch and host_repo_path must not be whitespace");
  }
  if (!hasBranch && !hasRepo) {
    failValidation("WorkspaceConfig requires at least one of branch or host_repo_path");
  }
  return {
    ...(hasRepo ? { host_repo_path: resolve(rawRepo) } : {}),
    ...(workspace.mount_path !== undefined ? { mount_path: workspace.mount_path } : {}),
    ...(workspace.read_only_anchor !== undefined
      ? { read_only_anchor: workspace.read_only_anchor }
      : {}),
    ...(hasBranch ? { branch } : {}),
    ...(workspace.git_repo !== undefined ? { git_repo: workspace.git_repo } : {}),
  };
}

export function validatePersistentDiskConfig(disk: PersistentDiskConfig): PersistentDiskConfig {
  if (!disk || typeof disk !== "object") {
    failValidation("PersistentDiskConfig must be an object");
  }
  const hasDiskId = typeof disk.disk_id === "string" && disk.disk_id.trim().length > 0;
  const hasCacheKey = typeof disk.cache_key === "string" && disk.cache_key.trim().length > 0;
  if (!hasDiskId && !hasCacheKey) {
    failValidation("PersistentDiskConfig requires either disk_id or cache_key");
  }
  if (hasDiskId && hasCacheKey) {
    failValidation("PersistentDiskConfig cannot set both disk_id and cache_key");
  }
  if (
    disk.mount_path !== undefined &&
    disk.mount_path.length > 0 &&
    disk.mount_path.trim().length === 0
  ) {
    failValidation("PersistentDiskConfig.mount_path must not be whitespace");
  }
  return {
    ...(hasDiskId && disk.disk_id !== undefined ? { disk_id: disk.disk_id } : {}),
    ...(hasCacheKey && disk.cache_key !== undefined ? { cache_key: disk.cache_key } : {}),
    ...(disk.mount_path !== undefined ? { mount_path: disk.mount_path } : {}),
    ...(disk.read_only !== undefined ? { read_only: disk.read_only } : {}),
  };
}

export function validateNonNegativeInteger(value: number, fieldName: string): number {
  if (!Number.isInteger(value) || value < 0) {
    failValidation(`${fieldName} must be a non-negative integer, got ${value}`);
  }
  return value;
}

export function assertNonEmptyGuestPath(value: unknown, fieldName = "guest_path"): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    failValidation(`${fieldName} must not be empty`);
  }
  if (value.includes("\0")) {
    failValidation(`${fieldName} must not contain NUL bytes`);
  }
  if (!value.startsWith("/")) {
    failValidation(`${fieldName} must be an absolute path: ${value}`);
  }
  if (value.split("/").includes("..")) {
    failValidation(`${fieldName} must not contain '..': ${value}`);
  }
  return value;
}

export function validateCopyFormat(value: unknown): CopyFormat {
  if (value !== CopyFormat.SINGLE_FILE && value !== CopyFormat.TAR && value !== CopyFormat.TAR_GZ) {
    failValidation(`format must be one of single_file, tar, tar_gz; got ${String(value)}`);
  }
  return value;
}

export function validateCopyArchiveFormat(value: unknown): CopyArchiveFormat {
  if (value !== CopyFormat.TAR && value !== CopyFormat.TAR_GZ) {
    failValidation(`archive format must be tar or tar_gz; got ${String(value)}`);
  }
  return value;
}

export function validateFileMode(mode: unknown): number {
  if (typeof mode !== "number" || !Number.isInteger(mode) || mode < 0 || mode > 0xffff_ffff) {
    failValidation(`mode must be a uint32 integer (0..4294967295), got ${String(mode)}`);
  }
  return mode;
}

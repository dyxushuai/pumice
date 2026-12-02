export type HostState = "ENROLLING" | "READY" | "DRAINING" | "OFFLINE" | "DRAINING_OFFLINE";

export type LeaseState = "PENDING" | "PLACED" | "RUNNING" | "COMPLETED" | "FAILED" | "EXPIRED";

export type AccessMode = "PROXY" | "DIRECT" | "HYBRID";

export type CacheMode = "RO" | "RW";

export type HubApiRole = "FLEET_ADMIN" | "CI_RUNNER" | "REVIEW_AGENT" | "MCP_CLIENT";

export interface HubHealthzResponse {
  status: string;
  service: string;
  version: string;
}

export interface FleetStatus {
  org_id: string;
  total_hosts: number;
  ready_hosts: number;
  mem_total_mib: number;
  mem_available_mib: number;
  active_sandboxes: number;
  active_leases: number;
  warm_c0_count: number;
  cache_key_count: number;
}

export interface WarmSpec {
  oci_image_digest: string;
  setup_script?: string | null;
  setup_script_hash?: string | null;
  arch: string;
  mem_mib: number;
  vcpu: number;
}

export interface WarmCacheSpec {
  cache_key: string;
  refresh_script: string;
  mount_path?: string;
  size_mib?: number;
  timeout_secs?: number;
  force_refresh?: boolean;
}

export interface WarmFleetRequest {
  spec: WarmSpec;
  labels?: Record<string, string>;
  host_ids?: string[];
  checkpoint_name?: string;
  setup_timeout_secs?: number;
  force?: boolean;
  dry_run?: boolean;
  cache?: WarmCacheSpec;
}

export interface WarmHostResult {
  host_id: string;
  c0_status: string;
  checkpoint_id: string | null;
  cache_status: string | null;
  error: string | null;
}

export interface WarmFleetResponse {
  warm_spec_hash: string;
  setup_script_sha256: string;
  matched_hosts: number;
  warmed_hosts: number;
  skipped_hosts: number;
  failed_hosts: number;
  results: WarmHostResult[];
}

export interface HostSummary {
  host_id: string;
  org_id: string;
  endpoint_url: string;
  state: HostState;
  arch: string;
  labels: Record<string, string>;
  mem_total_mib: number;
  mem_available_mib: number;
  mem_reserve_mib: number;
  active_sandboxes: number;
  max_sandboxes: number;
  spare_pool_warm: number;
  ficlone_supported: boolean;
  last_heartbeat_ms: number | null;
  created_at_ms: number;
  warm_c0_hashes: string[];
  cache_keys: string[];
}

export interface EnrollHostRequest {
  host_id: string;
  endpoint_url: string;
  auth_token_ref: string;
  ca_cert_pem?: string;
  arch?: string;
  labels?: Record<string, string>;
  max_sandboxes?: number;
  mem_reserve_mib?: number;
}

export interface HostStateChangeResult {
  host_id: string;
  state: HostState;
}

export interface DeleteHostResult {
  deleted: boolean;
}

export interface CreateLeaseRequest {
  idempotency_key?: string;
  arch?: string;
  labels?: Record<string, string>;
  warm_spec_hash?: string;
  warm_spec?: WarmSpec;
  cache_key?: string;
  cache_mount_path?: string;
  repo?: string;
  pr_number?: number;
  workspace_branch?: string;
  vcpu?: number;
  mem_mib?: number;
  ttl_secs?: number;
  access_mode?: AccessMode;
  cache_mode?: CacheMode;
  allow_exec?: boolean;
  allow_rollback?: boolean;
  allow_cas_sync?: boolean;
  allow_mcp?: boolean;
}

export interface DirectLeaseAccess {
  endpoint_url: string;
  sandbox_id: string;
  lease_token: string;
}

export interface LeaseRecord {
  lease_id: string;
  org_id: string;
  idempotency_key: string;
  state: LeaseState;
  principal_kind: string;
  repo: string | null;
  pr_number: number | null;
  host_id: string | null;
  sandbox_id: string | null;
  workspace_branch: string | null;
  access_mode: AccessMode;
  cache_mode: CacheMode;
  mem_mib: number;
  vcpu: number;
  ttl_secs: number;
  expires_at_ms: number;
  created_at_ms: number;
  updated_at_ms: number;
}

export interface LeaseResponse {
  lease: LeaseRecord;
  proxy_url: string | null;
  direct: DirectLeaseAccess | null;
}

export interface ReleaseLeaseResult {
  released: boolean;
  state: LeaseState;
}

export interface CreateOidcPolicyRequest {
  name: string;
  issuer?: string;
  audience?: string;
  repo_pattern: string;
  events?: string[];
  ref_pattern?: string;
  workflow_ref_pattern?: string;
  target_tier: string;
  egress_profile?: string;
  cache_mode?: CacheMode;
  max_concurrent_per_repo?: number;
  max_concurrent_per_pr?: number;
  max_lease_ttl_secs?: number;
  max_vcpu?: number;
  max_mem_mib?: number;
  enabled?: boolean;
}

export interface OidcPolicy {
  policy_id: string;
  org_id: string;
  name: string;
  issuer: string;
  audience: string;
  repo_pattern: string;
  events: string[];
  ref_pattern: string | null;
  workflow_ref_pattern: string | null;
  target_tier: string;
  egress_profile: string;
  cache_mode: CacheMode;
  max_concurrent_per_repo: number;
  max_concurrent_per_pr: number;
  max_lease_ttl_secs: number;
  max_vcpu: number;
  max_mem_mib: number;
  enabled: boolean;
  created_at_ms: number;
}

export interface DeleteOidcPolicyResult {
  deleted: boolean;
}

export interface MintHubApiTokenRequest {
  name: string;
  role: HubApiRole;
  allowed_tiers?: string[];
  ttl_secs?: number;
}

export interface MintedHubApiToken {
  token_id: string;
  token: string;
  org_id: string;
  name: string;
  role: HubApiRole;
  allowed_tiers: string[];
  expires_at_ms: number | null;
  created_at_ms: number;
}

export interface HubApiTokenSummary {
  token_id: string;
  org_id: string;
  name: string;
  role: HubApiRole;
  allowed_tiers: string[];
  expires_at_ms: number | null;
  revoked_at_ms: number | null;
  created_at_ms: number;
}

export interface RevokeHubApiTokenResult {
  deleted: boolean;
}

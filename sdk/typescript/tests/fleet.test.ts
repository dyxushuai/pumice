import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CommandExitStatus,
  CopyFormat,
  FleetClient,
  type FetchLike,
  PreconditionError,
  SandboxNotFoundError,
  SandboxState,
  UnauthorizedError,
} from "../src/index.js";

interface CapturedCall {
  method: string;
  url: string;
  headers: Headers;
  bodyText: string;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function createRecordingFetch(handler: (call: CapturedCall) => Promise<Response> | Response): {
  fetchImpl: FetchLike;
  calls: CapturedCall[];
} {
  const calls: CapturedCall[] = [];
  const fetchImpl: FetchLike = async (input, init) => {
    const url =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = new Headers(init?.headers);
    let bodyText = "";
    if (typeof init?.body === "string") {
      bodyText = init.body;
    } else if (init?.body instanceof Uint8Array) {
      bodyText = new TextDecoder().decode(init.body);
    }
    const call: CapturedCall = { method, url, headers, bodyText };
    calls.push(call);
    return await handler(call);
  };
  return { fetchImpl, calls };
}

describe("FleetClient", () => {
  it("resolves PUMICE_HUB_URL / PUMICE_HUB_TOKEN defaults and covers control plane APIs", async () => {
    const prevUrl = process.env.PUMICE_HUB_URL;
    const prevTok = process.env.PUMICE_HUB_TOKEN;
    process.env.PUMICE_HUB_URL = "https://hub.example.internal/";
    process.env.PUMICE_HUB_TOKEN = "pm_hub_env_token";

    try {
      const { fetchImpl, calls } = createRecordingFetch((call) => {
        const u = new URL(call.url);
        if (call.method === "GET" && u.pathname === "/v1/healthz") {
          return jsonResponse({ status: "ok", service: "pumice-hub", version: "0.5.0" });
        }
        if (call.method === "GET" && u.pathname === "/v1/fleet/status") {
          return jsonResponse({
            org_id: "default",
            total_hosts: 2,
            ready_hosts: 2,
            mem_total_mib: 65536,
            mem_available_mib: 60000,
            active_sandboxes: 1,
            active_leases: 1,
            warm_c0_count: 1,
            cache_key_count: 1,
          });
        }
        if (call.method === "GET" && u.pathname === "/v1/fleet/hosts") {
          return jsonResponse({
            hosts: [
              {
                host_id: "kvm-1",
                org_id: "default",
                endpoint_url: "https://kvm-1.internal:8443",
                state: "READY",
                arch: "x86_64",
                labels: { tier: "trusted" },
                mem_total_mib: 32768,
                mem_available_mib: 30000,
                mem_reserve_mib: 1024,
                active_sandboxes: 0,
                max_sandboxes: 64,
                spare_pool_warm: 1,
                ficlone_supported: true,
                last_heartbeat_ms: 1733000000000,
                created_at_ms: 1733000000000,
                warm_c0_hashes: ["sha256:abc"],
                cache_keys: ["cargo-main"],
              },
            ],
          });
        }
        if (call.method === "POST" && u.pathname === "/v1/fleet/hosts") {
          return jsonResponse(
            {
              host_id: "kvm-2",
              org_id: "default",
              endpoint_url: "https://kvm-2.internal:8443",
              state: "ENROLLING",
              arch: "x86_64",
              labels: {},
              mem_total_mib: 0,
              mem_available_mib: 0,
              mem_reserve_mib: 1024,
              active_sandboxes: 0,
              max_sandboxes: 64,
              spare_pool_warm: 0,
              ficlone_supported: false,
              last_heartbeat_ms: null,
              created_at_ms: 1733000000000,
              warm_c0_hashes: [],
              cache_keys: [],
            },
            201,
          );
        }
        if (call.method === "POST" && u.pathname === "/v1/fleet/hosts/kvm-2/drain") {
          return jsonResponse({ host_id: "kvm-2", state: "DRAINING" });
        }
        if (call.method === "POST" && u.pathname === "/v1/fleet/hosts/kvm-2/undrain") {
          return jsonResponse({ host_id: "kvm-2", state: "READY" });
        }
        if (call.method === "DELETE" && u.pathname === "/v1/fleet/hosts/kvm-2") {
          return jsonResponse({ deleted: true });
        }
        if (call.method === "POST" && u.pathname === "/v1/fleet/warm") {
          return jsonResponse({
            warm_spec_hash: "sha256:spec1",
            setup_script_sha256: "sha256:script1",
            matched_hosts: 1,
            warmed_hosts: 1,
            skipped_hosts: 0,
            failed_hosts: 0,
            results: [
              {
                host_id: "kvm-1",
                c0_status: "warmed",
                checkpoint_id: "cp-1",
                cache_status: "refreshed",
                error: null,
              },
            ],
          });
        }
        if (call.method === "POST" && u.pathname === "/v1/fleet/oidc-policies") {
          return jsonResponse(
            {
              policy_id: "pol-1",
              org_id: "default",
              name: "pr-untrusted",
              issuer: "https://token.actions.githubusercontent.com",
              audience: "pumice-hub",
              repo_pattern: "pumice-sh/pumice",
              events: ["pull_request"],
              ref_pattern: null,
              workflow_ref_pattern: null,
              target_tier: "untrusted-pr",
              egress_profile: "locked",
              cache_mode: "RO",
              max_concurrent_per_repo: 8,
              max_concurrent_per_pr: 2,
              max_lease_ttl_secs: 900,
              max_vcpu: 4,
              max_mem_mib: 4096,
              enabled: true,
              created_at_ms: 1733000000000,
            },
            201,
          );
        }
        if (call.method === "GET" && u.pathname === "/v1/fleet/oidc-policies") {
          return jsonResponse({ policies: [] });
        }
        if (call.method === "DELETE" && u.pathname === "/v1/fleet/oidc-policies/pol-1") {
          return jsonResponse({ deleted: true });
        }
        if (call.method === "POST" && u.pathname === "/v1/fleet/api-tokens") {
          return jsonResponse(
            {
              token_id: "tok-1",
              token: "pm_hub_minted",
              org_id: "default",
              name: "ci-bot",
              role: "CI_RUNNER",
              allowed_tiers: ["trusted"],
              expires_at_ms: null,
              created_at_ms: 1733000000000,
            },
            201,
          );
        }
        if (call.method === "GET" && u.pathname === "/v1/fleet/api-tokens") {
          return jsonResponse({ tokens: [] });
        }
        if (call.method === "DELETE" && u.pathname === "/v1/fleet/api-tokens/tok-1") {
          return jsonResponse({ deleted: true });
        }
        return jsonResponse({ error: { code: "NOT_FOUND", message: "unexpected route" } }, 404);
      });

      await using fleet = new FleetClient({ fetch: fetchImpl });
      assert.equal(fleet.baseUrl, "https://hub.example.internal");

      const health = await fleet.healthz();
      assert.equal(health.service, "pumice-hub");

      const status = await fleet.status();
      assert.equal(status.ready_hosts, 2);

      const hosts = await fleet.listHosts();
      assert.equal(hosts[0]?.host_id, "kvm-1");

      const enrolled = await fleet.enrollHost({
        host_id: "kvm-2",
        endpoint_url: "https://kvm-2.internal:8443",
        auth_token_ref: "env:KVM2_TOKEN",
      });
      assert.equal(enrolled.state, "ENROLLING");
      assert.equal((await fleet.drainHost("kvm-2")).state, "DRAINING");
      assert.equal((await fleet.undrainHost("kvm-2")).state, "READY");
      assert.equal((await fleet.deleteHost("kvm-2")).deleted, true);

      const warm = await fleet.warmFleet({
        spec: {
          oci_image_digest: "ghcr.io/pumice-sh/base@sha256:0000",
          arch: "x86_64",
          mem_mib: 512,
          vcpu: 2,
        },
      });
      assert.equal(warm.warmed_hosts, 1);

      const policy = await fleet.createOidcPolicy({
        name: "pr-untrusted",
        repo_pattern: "pumice-sh/pumice",
        target_tier: "untrusted-pr",
      });
      assert.equal(policy.policy_id, "pol-1");
      assert.deepEqual(await fleet.listOidcPolicies(), []);
      assert.equal((await fleet.deleteOidcPolicy("pol-1")).deleted, true);

      const token = await fleet.mintApiToken({ name: "ci-bot", role: "CI_RUNNER" });
      assert.equal(token.token, "pm_hub_minted");
      assert.deepEqual(await fleet.listApiTokens(), []);
      assert.equal((await fleet.revokeApiToken("tok-1")).deleted, true);

      assert.equal(
        calls.every((c) => c.headers.get("authorization") === "Bearer pm_hub_env_token"),
        true,
      );
    } finally {
      if (prevUrl === undefined) delete process.env.PUMICE_HUB_URL;
      else process.env.PUMICE_HUB_URL = prevUrl;
      if (prevTok === undefined) delete process.env.PUMICE_HUB_TOKEN;
      else process.env.PUMICE_HUB_TOKEN = prevTok;
    }
  });

  it("operates LeaseHandle over PROXY mode and idempotently releases via asyncDispose", async () => {
    const { fetchImpl, calls } = createRecordingFetch((call) => {
      const u = new URL(call.url);
      if (call.method === "POST" && u.pathname === "/v1/fleet/leases") {
        const parsed = JSON.parse(call.bodyText) as { idempotency_key: string };
        assert.ok(parsed.idempotency_key.length > 0);
        return jsonResponse(
          {
            lease: {
              lease_id: "lease-proxy-1",
              org_id: "default",
              idempotency_key: parsed.idempotency_key,
              state: "RUNNING",
              principal_kind: "oidc",
              repo: "pumice-sh/pumice",
              pr_number: 42,
              host_id: "kvm-1",
              sandbox_id: "sb-proxied",
              workspace_branch: null,
              access_mode: "PROXY",
              cache_mode: "RO",
              mem_mib: 512,
              vcpu: 2,
              ttl_secs: 900,
              expires_at_ms: 1733000900000,
              created_at_ms: 1733000000000,
              updated_at_ms: 1733000000000,
            },
            proxy_url: "/v1/fleet/leases/lease-proxy-1/proxy",
            direct: null,
          },
          201,
        );
      }
      if (
        call.method === "GET" &&
        u.pathname === "/v1/fleet/leases/lease-proxy-1/proxy/v1/sandboxes/sb-proxied"
      ) {
        return jsonResponse({
          sandbox: {
            id: "sb-proxied",
            name: "sb-proxied",
            state: SandboxState.RUNNING,
            vcpu_count: 2,
            mem_size_mib: 512,
            created_at_unix_ms: 1733000000000,
            boot_count: 1,
            labels: {},
            assets_dir: "/assets",
          },
        });
      }
      if (
        call.method === "POST" &&
        u.pathname === "/v1/fleet/leases/lease-proxy-1/proxy/v1/sandboxes/sb-proxied/run"
      ) {
        return jsonResponse({
          exit_code: 0,
          signal: 0,
          status: CommandExitStatus.EXITED,
          stdout: "ok\n",
          stderr: "",
          stdout_b64: Buffer.from("ok\n").toString("base64"),
          stderr_b64: "",
          timed_out: false,
          cancelled: false,
          error_message: "",
          duration_ms: 4,
        });
      }
      if (
        call.method === "PUT" &&
        u.pathname === "/v1/fleet/leases/lease-proxy-1/proxy/v1/sandboxes/sb-proxied/files"
      ) {
        assert.equal(u.searchParams.get("path"), "/tmp/check.txt");
        assert.equal(u.searchParams.get("format"), CopyFormat.SINGLE_FILE);
        return jsonResponse({ bytes_written: 5, files_transferred: 1 });
      }
      if (
        call.method === "POST" &&
        u.pathname === "/v1/fleet/leases/lease-proxy-1/proxy/v1/sandboxes/sb-proxied/rollback"
      ) {
        return jsonResponse({
          sandbox: {
            id: "sb-proxied",
            name: "sb-proxied",
            state: SandboxState.RUNNING,
            vcpu_count: 2,
            mem_size_mib: 512,
            created_at_unix_ms: 1733000000000,
            boot_count: 1,
            labels: {},
            assets_dir: "/assets",
          },
          epoch_id: 2,
          dirty_pages_discarded: 12,
          rollback_us: 750,
        });
      }
      if (call.method === "DELETE" && u.pathname === "/v1/fleet/leases/lease-proxy-1") {
        return jsonResponse({ released: true, state: "COMPLETED" });
      }
      return jsonResponse({ error: { code: "NOT_FOUND", message: "not found" } }, 404);
    });

    const fleet = new FleetClient({
      baseUrl: "https://hub.pumice.internal",
      authToken: "oidc.jwt.value",
      fetch: fetchImpl,
    });

    const lease = await fleet.createLease({ access_mode: "PROXY" });
    try {
      const info = await lease.getSandbox();
      assert.equal(info.id, "sb-proxied");

      const copy = await lease.copyTo("/tmp/check.txt", "hello");
      assert.equal(copy.bytes_written, 5);

      const runRes = await lease.run({ argv: ["/bin/echo", "ok"] });
      assert.equal(runRes.stdout, "ok\n");

      const rb = await lease.rollback();
      assert.equal(rb.rollback_us, 750);

      const firstRelease = await lease.release();
      const secondRelease = await lease.release();
      assert.equal(firstRelease.released, true);
      assert.equal(secondRelease.state, "COMPLETED");
      assert.equal(lease.released, true);
    } finally {
      await lease[Symbol.asyncDispose]();
    }

    const deleteCalls = calls.filter((c) => c.method === "DELETE");
    assert.equal(deleteCalls.length, 1);
    assert.equal(
      calls
        .filter((c) => c.url.includes("/proxy/"))
        .every((c) => c.headers.get("authorization") === "Bearer oidc.jwt.value"),
      true,
    );
  });

  it("supports DIRECT preference and explicit preferDirect=false on HYBRID leases + HTTP error mapping", async () => {
    const { fetchImpl, calls } = createRecordingFetch((call) => {
      const u = new URL(call.url);
      if (call.method === "POST" && u.pathname === "/v1/fleet/leases") {
        return jsonResponse(
          {
            lease: {
              lease_id: "lease-hybrid-1",
              org_id: "default",
              idempotency_key: "fixed-key",
              state: "RUNNING",
              principal_kind: "api_token",
              repo: null,
              pr_number: null,
              host_id: "kvm-direct",
              sandbox_id: "sb-direct",
              workspace_branch: "feature/test",
              access_mode: "HYBRID",
              cache_mode: "RW",
              mem_mib: 1024,
              vcpu: 4,
              ttl_secs: 600,
              expires_at_ms: 1733000600000,
              created_at_ms: 1733000000000,
              updated_at_ms: 1733000000000,
            },
            proxy_url: "/v1/fleet/leases/lease-hybrid-1/proxy",
            direct: {
              endpoint_url: "https://kvm-direct.ts.net:8443",
              sandbox_id: "sb-direct",
              lease_token: "pm_lease_direct_secret",
            },
          },
          201,
        );
      }
      if (
        call.method === "POST" &&
        call.url === "https://kvm-direct.ts.net:8443/v1/sandboxes/sb-direct/run"
      ) {
        assert.equal(call.headers.get("authorization"), "Bearer pm_lease_direct_secret");
        return jsonResponse({
          exit_code: 0,
          signal: 0,
          status: CommandExitStatus.EXITED,
          stdout: "direct",
          stderr: "",
          stdout_b64: "",
          stderr_b64: "",
          timed_out: false,
          cancelled: false,
          error_message: "",
          duration_ms: 2,
        });
      }
      if (
        call.method === "POST" &&
        call.url ===
          "https://hub.example/v1/fleet/leases/lease-hybrid-1/proxy/v1/sandboxes/sb-direct/run"
      ) {
        assert.equal(call.headers.get("authorization"), "Bearer pm_hub_admin");
        return jsonResponse({
          exit_code: 0,
          signal: 0,
          status: CommandExitStatus.EXITED,
          stdout: "proxied",
          stderr: "",
          stdout_b64: "",
          stderr_b64: "",
          timed_out: false,
          cancelled: false,
          error_message: "",
          duration_ms: 3,
        });
      }
      if (call.method === "GET" && u.pathname === "/v1/fleet/hosts/missing") {
        return jsonResponse({ error: { code: "NOT_FOUND", message: "host not found" } }, 404);
      }
      if (call.method === "DELETE" && u.pathname === "/v1/fleet/hosts/busy") {
        return jsonResponse(
          { error: { code: "FAILED_PRECONDITION", message: "active leases" } },
          409,
        );
      }
      if (call.method === "GET" && u.pathname === "/v1/fleet/status") {
        return jsonResponse({ error: { code: "UNAUTHENTICATED", message: "bad token" } }, 401);
      }
      return jsonResponse({ released: true, state: "COMPLETED" });
    });

    const fleet = new FleetClient({
      baseUrl: "https://hub.example",
      authToken: "pm_hub_admin",
      fetch: fetchImpl,
    });

    await using lease = await fleet.createLease({
      idempotency_key: "fixed-key",
      access_mode: "HYBRID",
    });
    const directRun = await lease.run({ argv: ["/bin/true"] });
    assert.equal(directRun.stdout, "direct");

    const proxyClient = lease.connectSandbox({ preferDirect: false });
    const proxyRun = await proxyClient.runCommand(lease.sandboxId, { argv: ["/bin/true"] });
    assert.equal(proxyRun.stdout, "proxied");

    await assert.rejects(() => fleet.getHost("missing"), SandboxNotFoundError);
    await assert.rejects(() => fleet.deleteHost("busy"), PreconditionError);
    await assert.rejects(() => fleet.status(), UnauthorizedError);
    assert.equal(
      calls.some((c) => c.url.startsWith("https://kvm-direct.ts.net:8443/")),
      true,
    );
  });
});

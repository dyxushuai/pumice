import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CommandExitStatus,
  ProxyUpstreamTlsMode,
  PumiceClient,
  type RunStreamEvent,
  SandboxState,
  isRunSuccess,
} from "../src/index.js";

const liveHttpUrl = process.env.PUMICE_LIVE_HTTP_URL?.trim() ?? "";
const liveCheckpoint = process.env.PUMICE_LIVE_CHECKPOINT?.trim() ?? "";
const liveToken =
  process.env.PUMICE_LIVE_HTTP_AUTH_TOKEN?.trim() || process.env.PUMICE_HTTP_AUTH_TOKEN?.trim();

const skipReason =
  !liveHttpUrl || !liveCheckpoint
    ? "set PUMICE_LIVE_HTTP_URL and PUMICE_LIVE_CHECKPOINT to run live KVM TypeScript SDK test"
    : false;

describe("live KVM HTTP SDK", () => {
  it("runs fork, exec, stream, file copy, rollback, hot-reload, disk CRUD, and RolloutPool against live pumiced HTTP API", {
    skip: skipReason,
  }, async () => {
    const client = new PumiceClient({
      baseUrl: liveHttpUrl,
      ...(liveToken ? { authToken: liveToken } : {}),
    });

    const health = await client.healthz();
    assert.equal(health.status, "ok");

    const caps = await client.capabilities();
    assert.equal(caps.kvm_available, true);
    assert.ok(caps.host.host_arch.length > 0);
    assert.equal(caps.capability_flags.file_copy, true);

    const checkpoints = await client.listCheckpoints();
    assert.ok(checkpoints.some((cp) => cp.id === liveCheckpoint));

    const diskId = `ts-live-disk-${Date.now()}`;
    const disk = await client.createDisk({
      id: diskId,
      size_bytes: 32 * 1024 * 1024,
      label: "ts-live",
    });
    assert.equal(disk.id, diskId);
    const snap = await client.snapshotDisk(diskId, "s1");
    assert.equal(snap.disk.id, diskId);
    assert.equal(snap.snapshot_id, "s1");
    const deletedDisk = await client.deleteDisk(diskId);
    assert.equal(deletedDisk.deleted, true);

    await using sb = await client.forkSandbox(liveCheckpoint, { name: "ts-live-check" });
    assert.equal(sb.info.state, SandboxState.READY);

    const writeRes = await sb.run([
      "/bin/sh",
      "-c",
      "echo dirty > /tmp/ts-live && cat /tmp/ts-live",
    ]);
    assert.equal(isRunSuccess(writeRes), true, writeRes.stderr);
    assert.equal(writeRes.stdout.trim(), "dirty");

    const streamEvents: RunStreamEvent[] = [];
    for await (const ev of sb.runStream([
      "/bin/sh",
      "-c",
      "echo live-stream-out && echo live-stream-err >&2",
    ])) {
      streamEvents.push(ev);
    }
    const streamStdout = streamEvents
      .filter((ev) => ev.type === "stdout")
      .map((ev) => ev.data)
      .join("");
    const streamStderr = streamEvents
      .filter((ev) => ev.type === "stderr")
      .map((ev) => ev.data)
      .join("");
    const exitEv = streamEvents.find((ev) => ev.type === "exit");
    assert.match(streamStdout, /live-stream-out/);
    assert.match(streamStderr, /live-stream-err/);
    assert.equal(exitEv?.type, "exit");
    assert.equal(exitEv?.status, CommandExitStatus.EXITED);
    assert.equal(exitEv?.exit_code, 0);

    const payload = new Uint8Array([0x00, 0x41, 0x42, 0x7f, 0xff, 0x10]);
    const copyInRes = await sb.copyInBytes(payload, "/tmp/ts-live-copy.bin", { mode: 0o640 });
    assert.equal(copyInRes.bytes_written, payload.byteLength);
    const copyOutRes = await sb.copyOutBytes("/tmp/ts-live-copy.bin");
    assert.deepEqual(copyOutRes, payload);

    const netUpdated = await sb.updateNetwork({
      enabled: true,
      allowed_hosts: ["api.openai.com:443"],
      deny_connect: true,
      upstream_tls_mode: ProxyUpstreamTlsMode.ALL_ALLOWLISTED,
    });
    assert.equal(netUpdated.network?.enabled, true);
    assert.equal(netUpdated.network?.upstream_tls_mode, ProxyUpstreamTlsMode.ALL_ALLOWLISTED);
    assert.deepEqual(await sb.listPtySessions(), []);

    const rb = await sb.rollback();
    assert.ok(rb.epoch_id >= 1);

    const checkRes = await sb.run(["/bin/sh", "-c", "test ! -e /tmp/ts-live && echo clean"]);
    assert.equal(isRunSuccess(checkRes), true, checkRes.stderr);
    assert.equal(checkRes.stdout.trim(), "clean");

    await using pool = client.rolloutPool(liveCheckpoint, { size: 2 });
    const outputs = await pool.map([0, 1, 2, 3], async (worker, taskId) => {
      const res = await worker.run([
        "/bin/sh",
        "-c",
        `test ! -e /tmp/pool-marker && echo t-${taskId} > /tmp/pool-marker && cat /tmp/pool-marker`,
      ]);
      assert.equal(isRunSuccess(res), true, res.stderr);
      return res.stdout.trim();
    });
    assert.deepEqual(outputs, ["t-0", "t-1", "t-2", "t-3"]);
  });
});

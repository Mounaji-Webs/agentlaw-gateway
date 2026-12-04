import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { stringify as stringifyYaml } from "yaml";
import { generateKeyPair, parseManifest, signManifest } from "@agentlaw/core";

// A client that dies without a close handshake — SIGKILL, a CI job cancelled by
// `concurrency` — leaves the gateway with nothing but EOF on stdin. Until oct-2026
// the gateway ignored it: six gateway+server pairs from cancelled agentlaw jobs
// lived 15 days on the CI host. This drives the BUILT cli over raw pipes so no
// SDK close() can paper over it, and checks the downstream server died too.
const pkgDir = dirname(dirname(fileURLToPath(import.meta.url)));
const cliPath = join(pkgDir, "dist", "cli.js");
const mockPath = join(pkgDir, "test", "fixtures", "mock-server.mjs");

const POLICY_YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: shutdown, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: pid
    match: { server: mock, tool: get_pid }
    effect: allow
credentials:
  mock: { env: none }
audit: { dir: unused }
`;

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

test("client EOF on stdin: gateway exits and takes the downstream server with it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-shutdown-"));
  const keys = generateKeyPair();
  const signed = signManifest(parseManifest(POLICY_YAML), { privateKeyPem: keys.privateKeyPem, keyId: "shutdown" });
  writeFileSync(join(dir, "policy.yaml"), stringifyYaml(signed));
  writeFileSync(join(dir, "policy.pub"), keys.publicKeyPem);

  const gateway = spawn(
    process.execPath,
    [
      cliPath,
      "--policy", join(dir, "policy.yaml"),
      "--trust", join(dir, "policy.pub"),
      "--server-name", "mock",
      "--audit-dir", join(dir, "audit"),
      "--", process.execPath, mockPath,
    ],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  const exited = new Promise<number | null>((resolve) => gateway.once("exit", (code) => resolve(code)));

  const pending = new Map<number, (msg: { result?: { content?: Array<{ text?: string }> } }) => void>();
  let buffer = "";
  gateway.stdout.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    let nl: number;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (line === "") continue;
      const msg = JSON.parse(line) as { id?: number };
      if (msg.id !== undefined) pending.get(msg.id)?.(msg);
    }
  });
  const send = (msg: object) => gateway.stdin.write(`${JSON.stringify(msg)}\n`);
  const request = (id: number, method: string, params: object) =>
    new Promise<{ result?: { content?: Array<{ text?: string }> } }>((resolve) => {
      pending.set(id, resolve);
      send({ jsonrpc: "2.0", id, method, params });
    });

  let mockPid = 0;
  try {
    await request(1, "initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "shutdown-test", version: "0.0.1" },
    });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    const res = await request(2, "tools/call", { name: "get_pid", arguments: {} });
    mockPid = Number(res.result?.content?.[0]?.text);
    assert.ok(mockPid > 0 && alive(mockPid), "downstream mock server should be running");

    gateway.stdin.end(); // what the gateway sees when its client is killed

    const code = await Promise.race([exited, new Promise<"timeout">((r) => setTimeout(() => r("timeout"), 10_000).unref())]);
    assert.notEqual(code, "timeout", "gateway must exit on client EOF");
    assert.equal(alive(mockPid), false, "downstream server must not outlive the gateway");
  } finally {
    // Never leave what this test is about on the runner, even when it fails.
    if (gateway.exitCode === null) gateway.kill("SIGKILL");
    if (mockPid > 0 && alive(mockPid)) process.kill(mockPid, "SIGKILL");
  }
});

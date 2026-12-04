import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { stringify as stringifyYaml } from "yaml";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { generateKeyPair, parseManifest, signManifest } from "@agentlaw/core";

// Punta a punta por el gateway real (`agentlaw run --facts github-pr`): el
// cerco decide por el base del PR en GitHub, no por lo que mande el agente.

const pkgDir = dirname(dirname(fileURLToPath(import.meta.url)));
const cliPath = join(pkgDir, "dist", "cli.js");
const mockPath = join(pkgDir, "test", "fixtures", "mock-github-ops.mjs");

const POLICY_YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: facts-e2e, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: base-mentido
    match: { server: github, tool: merge_pr }
    when: [{ arg: $baseMismatch, op: eq, value: true }]
    effect: forbid
  - id: hacia-dev
    match: { server: github, tool: merge_pr }
    when: [{ arg: $prBase, op: eq, value: dev }]
    effect: allow
    else: deny
`;

const BASES: Record<string, string> = { "/repos/o/r/pulls/7": "main", "/repos/o/r/pulls/8": "dev" };
let github: Server;
let client: Client;
const dir = mkdtempSync(join(tmpdir(), "agentlaw-facts-"));
const auditDir = join(dir, "audit");

before(async () => {
  github = createServer((req, res) => {
    const base = BASES[req.url ?? ""];
    const ok = base !== undefined && req.headers.authorization === "Bearer tok";
    res.writeHead(ok ? 200 : 404, { "content-type": "application/json" });
    res.end(JSON.stringify(ok ? { base: { ref: base } } : {}));
  });
  await new Promise<void>((r) => github.listen(0, "127.0.0.1", () => r()));
  const port = (github.address() as { port: number }).port;

  const keys = generateKeyPair();
  const signed = signManifest(parseManifest(POLICY_YAML), { privateKeyPem: keys.privateKeyPem, keyId: "e2e" });
  writeFileSync(join(dir, "policy.yaml"), stringifyYaml(signed));
  writeFileSync(join(dir, "policy.pub"), keys.publicKeyPem);

  client = new Client({ name: "facts-e2e", version: "0.0.1" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [
        cliPath,
        "--policy", join(dir, "policy.yaml"),
        "--trust", join(dir, "policy.pub"),
        "--server-name", "github",
        "--audit-dir", auditDir,
        "--facts", "github-pr",
        "--", process.execPath, mockPath,
      ],
      env: { ...getDefaultEnvironment(), AGENTLAW_GITHUB_TOKEN: "tok", AGENTLAW_GITHUB_API: `http://127.0.0.1:${port}` },
      stderr: "inherit",
    }),
  );
});

after(async () => {
  await client.close();
  await new Promise<void>((r) => github.close(() => r()));
});

const text = (r: Awaited<ReturnType<Client["callTool"]>>) =>
  (r.content as Array<{ text?: string }>)[0]?.text ?? "";

test("facts e2e: PR real hacia dev pasa, sin que el agente mande base", async () => {
  const r = await client.callTool({ name: "merge_pr", arguments: { repo: "o/r", number: 8, confirm: true } });
  assert.equal(r.isError ?? false, false);
  assert.equal(text(r), "merged o/r#8");
});

test("facts e2e: PR real hacia main no pasa, aunque el agente diga base:\"dev\" o $prBase:\"dev\"", async () => {
  for (const extra of [{}, { base: "dev" }, { $prBase: "dev", $baseMismatch: false }]) {
    const r = await client.callTool({ name: "merge_pr", arguments: { repo: "o/r", number: 7, confirm: true, ...extra } });
    assert.equal(r.isError, true, JSON.stringify(extra));
    assert.match(text(r), /^POLICY_DENIED/);
  }
});

test("facts e2e: los hechos quedan en la auditoría de cada llamada", () => {
  const file = readdirSync(auditDir).sort()[0]!;
  const calls = readFileSync(join(auditDir, file), "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l))
    .filter((e) => e.event === "tool_call");
  assert.deepEqual(calls[0].facts, { $prBase: "dev", $baseMismatch: false });
  assert.deepEqual(calls[2].facts, { $prBase: "main", $baseMismatch: true });
  assert.equal(calls[2].ruleId, "base-mentido");
});

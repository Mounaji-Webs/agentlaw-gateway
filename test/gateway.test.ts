import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { stringify as stringifyYaml } from "yaml";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { getDefaultEnvironment, StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { generateKeyPair, parseManifest, signManifest } from "@agentlaw/core";
import { verifyAuditDir, type AuditEntry } from "@agentlaw/audit";
import { existsSync, readFileSync, readdirSync } from "node:fs";

const execFileAsync = promisify(execFile);
const pkgDir = dirname(dirname(fileURLToPath(import.meta.url)));
const cliPath = join(pkgDir, "dist", "cli.js");
const mockPath = join(pkgDir, "test", "fixtures", "mock-server.mjs");

const POLICY_YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: e2e, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: reads
    match: { server: mock, tool: ["read_*", "get_env"] }
    effect: allow
  - id: writes-sandbox
    match: { server: mock, tool: write_file }
    when: [{ arg: path, op: startsWith, value: "/sandbox/" }]
    effect: allow
    else: deny
    reason: writes only inside /sandbox
  - id: deletes
    match: { server: mock, tool: "delete_*" }
    effect: forbid
    reason: destructive tools are forbidden
credentials:
  mock: { env: none }
audit: { dir: unused, redactArgs: [content] }
`;

const dir = mkdtempSync(join(tmpdir(), "agentlaw-e2e-"));
const auditDir = join(dir, "audit");
const policyPath = join(dir, "policy.yaml");
const trustPath = join(dir, "policy.pub");

let client: Client;

before(async () => {
  const keys = generateKeyPair();
  const signed = signManifest(parseManifest(POLICY_YAML), {
    privateKeyPem: keys.privateKeyPem,
    keyId: "e2e",
  });
  writeFileSync(policyPath, stringifyYaml(signed));
  writeFileSync(trustPath, keys.publicKeyPem);

  client = new Client({ name: "e2e-client", version: "0.0.1" });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [
      cliPath,
      "--policy", policyPath,
      "--trust", trustPath,
      "--server-name", "mock",
      "--audit-dir", auditDir,
      "--", process.execPath, mockPath,
    ],
    env: { ...getDefaultEnvironment(), SECRET_TEST: "hunter2" },
    stderr: "inherit",
  });
  await client.connect(transport);
});

after(async () => {
  await client.close();
});

function firstText(result: Awaited<ReturnType<Client["callTool"]>>): string {
  const content = result.content as Array<{ type: string; text?: string }>;
  return content[0]?.text ?? "";
}

test("tools/list passes through untouched (single-server mode)", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(
    tools.map((tool) => tool.name).sort(),
    ["create_payment", "delete_file", "get_env", "get_pid", "read_file", "write_file"],
  );
});

test("allow: read_file reaches the downstream and returns its result", async () => {
  const result = await client.callTool({ name: "read_file", arguments: { path: "/sandbox/a.txt" } });
  assert.equal(result.isError ?? false, false);
  assert.equal(firstText(result), "contents of /sandbox/a.txt");
});

test("conditional allow: write inside sandbox passes, outside is POLICY_DENIED", async () => {
  const inside = await client.callTool({
    name: "write_file",
    arguments: { path: "/sandbox/ok.txt", content: "hi" },
  });
  assert.equal(inside.isError ?? false, false);

  const outside = await client.callTool({
    name: "write_file",
    arguments: { path: "/etc/passwd", content: "pwn" },
  });
  assert.equal(outside.isError, true);
  assert.match(firstText(outside), /^POLICY_DENIED rule=writes-sandbox/);
});

test("forbid: delete_file is denied and the session stays alive", async () => {
  const result = await client.callTool({ name: "delete_file", arguments: { path: "/sandbox/a.txt" } });
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_DENIED rule=deletes/);

  // session still works after a denial
  const again = await client.callTool({ name: "read_file", arguments: { path: "/x" } });
  assert.equal(again.isError ?? false, false);
});

test("credential scoping: env 'none' strips variables from the downstream", async () => {
  const result = await client.callTool({ name: "get_env", arguments: { name: "SECRET_TEST" } });
  assert.equal(firstText(result), "unset");
});

test("audit: write-ahead entries exist, chain verifies, sensitive args redacted", async () => {
  const report = await verifyAuditDir(auditDir);
  assert.equal(report.ok, true, JSON.stringify(report.error));

  const file = readdirSync(auditDir).sort()[0]!;
  const entries = readFileSync(join(auditDir, file), "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line) as AuditEntry);

  const denied = entries.find((e) => e.event === "tool_call" && e.ruleId === "writes-sandbox" && e.decision === "deny");
  assert.ok(denied, "denied write must be audited");

  const write = entries.find((e) => e.event === "tool_call" && e.tool === "write_file");
  assert.equal((write!.args as { content: string }).content, "[REDACTED]");
  assert.match(write!.argsHash as string, /^sha256:/);
});

// --- terminal approval flow: exercises the real facade.ts approve branch
// via a scripted ApprovalChannel (test/fixtures/approval-gateway.mjs), a
// separate subprocess per scenario, no real TTY touched. ------------------

const APPROVALS_POLICY_YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: approvals-e2e, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: pay
    match: { server: mock, tool: create_payment }
    effect: approve
approvals:
  mode: terminal
  timeoutMs: 800
`;

const fixturesDir = join(pkgDir, "test", "fixtures");
const approvalGatewayPath = join(fixturesDir, "approval-gateway.mjs");

async function runApprovalScenario(answer: "approve" | "deny" | "timeout" | "throw") {
  const scenarioDir = mkdtempSync(join(tmpdir(), `agentlaw-approve-${answer}-`));
  const auditDir = join(scenarioDir, "audit");
  const policyPath = join(scenarioDir, "policy.yaml");
  const trustPath = join(scenarioDir, "policy.pub");

  const keys = generateKeyPair();
  const signed = signManifest(parseManifest(APPROVALS_POLICY_YAML), {
    privateKeyPem: keys.privateKeyPem,
    keyId: "approvals-e2e",
  });
  writeFileSync(policyPath, stringifyYaml(signed));
  writeFileSync(trustPath, keys.publicKeyPem);

  const scenarioClient = new Client({ name: "approvals-e2e-client", version: "0.0.1" });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [approvalGatewayPath],
    env: {
      ...getDefaultEnvironment(),
      POLICY: policyPath,
      TRUST: trustPath,
      AUDIT_DIR: auditDir,
      SERVER_NAME: "mock",
      APPROVAL_ANSWER: answer,
    },
    stderr: "inherit",
  });
  await scenarioClient.connect(transport);

  const result = await scenarioClient.callTool({ name: "create_payment", arguments: { amount: 500 } });
  await scenarioClient.close();

  const file = readdirSync(auditDir).sort()[0]!;
  const entries = readFileSync(join(auditDir, file), "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line) as AuditEntry);

  return { result, entries };
}

test("terminal approval: approved answer forwards the call to the downstream", async () => {
  const { result, entries } = await runApprovalScenario("approve");
  assert.equal(result.isError ?? false, false);
  assert.equal(firstText(result), "paid 500");

  const requested = entries.find((e) => e.event === "approval_requested" && e.ruleId === "pay");
  assert.ok(requested, "approval_requested must be audited");
  const resolved = entries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay");
  assert.equal(resolved?.outcome, "approved");
});

test("terminal approval: denied answer rejects the call with POLICY_APPROVAL_DENIED", async () => {
  const { result, entries } = await runApprovalScenario("deny");
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_APPROVAL_DENIED rule=pay/);

  const resolved = entries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay");
  assert.equal(resolved?.outcome, "denied");
});

test("terminal approval: a channel that never answers times out and denies (onTimeout: deny)", async () => {
  const { result, entries } = await runApprovalScenario("timeout");
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_APPROVAL_TIMEOUT rule=pay/);

  const resolved = entries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay");
  assert.equal(resolved?.outcome, "timeout");
});

test("terminal approval: a channel that throws is treated as denied, never fails open", async () => {
  const { result, entries } = await runApprovalScenario("throw");
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_APPROVAL_DENIED rule=pay/);

  const resolved = entries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay");
  assert.equal(resolved?.outcome, "denied");
});

// --- external approval flow: approvals.mode:"external", the cross-host
// channel the CLI wires to SupabaseApprovalChannel when Supabase is
// configured. Same real facade.ts approve branch, a fake channel/remote sink
// injected via GatewayOptions instead (test/fixtures/approval-external-gateway.mjs). ---

const APPROVALS_EXTERNAL_POLICY_YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: approvals-external-e2e, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: pay
    match: { server: mock, tool: create_payment }
    effect: approve
approvals:
  mode: external
  timeoutMs: 800
`;

const approvalExternalGatewayPath = join(fixturesDir, "approval-external-gateway.mjs");

async function runExternalApprovalScenario(opts: { answer?: "approve" | "deny"; noChannel?: boolean; mirror?: boolean; session?: string; args?: Record<string, unknown> }) {
  const scenarioDir = mkdtempSync(join(tmpdir(), "agentlaw-approve-external-"));
  const auditDir = join(scenarioDir, "audit");
  const remoteLog = join(scenarioDir, "remote.jsonl");
  const policyPath = join(scenarioDir, "policy.yaml");
  const trustPath = join(scenarioDir, "policy.pub");

  const keys = generateKeyPair();
  const signed = signManifest(parseManifest(APPROVALS_EXTERNAL_POLICY_YAML), {
    privateKeyPem: keys.privateKeyPem,
    keyId: "approvals-external-e2e",
  });
  writeFileSync(policyPath, stringifyYaml(signed));
  writeFileSync(trustPath, keys.publicKeyPem);

  const scenarioClient = new Client({ name: "approvals-external-e2e-client", version: "0.0.1" });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [approvalExternalGatewayPath],
    env: {
      ...getDefaultEnvironment(),
      POLICY: policyPath,
      TRUST: trustPath,
      AUDIT_DIR: auditDir,
      SERVER_NAME: "mock",
      ...(opts.answer !== undefined ? { APPROVAL_ANSWER: opts.answer } : {}),
      ...(opts.noChannel ? { NO_CHANNEL: "1" } : {}),
      ...(opts.mirror ? { REMOTE_LOG: remoteLog } : {}),
      ...(opts.session ? { SESSION: opts.session } : {}),
      REQUEST_LOG: join(scenarioDir, "requests.jsonl"),
    },
    stderr: "inherit",
  });
  await scenarioClient.connect(transport);

  const result = await scenarioClient.callTool({ name: "create_payment", arguments: opts.args ?? { amount: 500 } });
  await scenarioClient.close();
  const requestsPath = join(scenarioDir, "requests.jsonl");
  const requests = existsSync(requestsPath)
    ? readFileSync(requestsPath, "utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l) as { session?: string; args: Record<string, unknown> })
    : [];

  const remoteEntries = opts.mirror
    ? readFileSync(remoteLog, "utf8")
        .split("\n")
        .filter((line) => line.trim() !== "")
        .map((line) => JSON.parse(line) as { event: string; ruleId?: string; outcome?: string })
    : [];

  const localFile = readdirSync(auditDir).sort()[0]!;
  const localEntries = readFileSync(join(auditDir, localFile), "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "")
    .map((line) => JSON.parse(line) as { event: string; ruleId?: string; outcome?: string; reason?: string; channel?: string });

  return { result, remoteEntries, localEntries, requests };
}

test("external approval: approved answer forwards the call and mirrors both audit events remotely", async () => {
  const { result, remoteEntries } = await runExternalApprovalScenario({ answer: "approve", mirror: true });
  assert.equal(result.isError ?? false, false);
  assert.equal(firstText(result), "paid 500");

  const requested = remoteEntries.find((e) => e.event === "approval_requested" && e.ruleId === "pay");
  assert.ok(requested, "approval_requested must be mirrored to the remote sink");
  const resolved = remoteEntries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay");
  assert.equal(resolved?.outcome, "approved");
});

test("external approval: an answer resolved from an approval UI card is audited with via", async () => {
  const { result, remoteEntries, localEntries } = await runExternalApprovalScenario({ answer: "approve-focus", mirror: true });
  assert.equal(firstText(result), "paid 500");
  const local = localEntries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay") as { outcome?: string; via?: string } | undefined;
  assert.equal(local?.outcome, "approved");
  assert.equal(local?.via, "ui:host-1");
  const remote = remoteEntries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay") as { via?: string } | undefined;
  assert.equal(remote?.via, "ui:host-1");
});

test("external approval: a channel answering a truthy non-boolean is denied, never fails open", async () => {
  const { result, localEntries } = await runExternalApprovalScenario({ answer: "truthy-string" });
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_APPROVAL_DENIED rule=pay/);
  const resolved = localEntries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay") as { via?: string } | undefined;
  assert.equal(resolved?.via, undefined, "no via without an object answer");
});

test("external approval: denied answer rejects the call with POLICY_APPROVAL_DENIED", async () => {
  const { result } = await runExternalApprovalScenario({ answer: "deny" });
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_APPROVAL_DENIED rule=pay/);
});

test("external approval: no channel injected stays fail-closed (mode alone never opens the door)", async () => {
  const { result } = await runExternalApprovalScenario({ noChannel: true });
  assert.equal(result.isError, true);
  assert.match(firstText(result), /^POLICY_APPROVAL_REQUIRED rule=pay/);
});

// Denegar
// sin dejar rastro hace que un host mal cableado y un host donde nadie pidió
// nada tengan EXACTAMENTE la misma auditoría.
test("external approval declared but no channel wired: denies, and the audit chain says why", async () => {
  const { result, localEntries } = await runExternalApprovalScenario({ noChannel: true });
  assert.equal(result.isError, true);

  const requested = localEntries.find((e) => e.event === "approval_requested" && e.ruleId === "pay");
  assert.ok(requested, "the attempt must be in the chain even when there is nowhere to ask");
  assert.equal(requested?.channel, "none");

  const resolved = localEntries.find((e) => e.event === "approval_resolved" && e.ruleId === "pay");
  assert.equal(resolved?.outcome, "denied");
  assert.match(resolved?.reason ?? "", /no approval channel was configured/);
});

test("fail-closed: unsigned policy exits nonzero before serving any tool", async () => {
  const unsignedPath = join(dir, "unsigned.yaml");
  writeFileSync(unsignedPath, POLICY_YAML);
  await assert.rejects(
    execFileAsync(
      process.execPath,
      [cliPath, "--policy", unsignedPath, "--trust", trustPath, "--", process.execPath, mockPath],
      { timeout: 15_000 },
    ),
    (err: { code?: number; stderr?: string }) => {
      assert.equal(err.code, 1);
      assert.match(err.stderr ?? "", /POLICY_UNTRUSTED/);
      return true;
    },
  );
});

test("external approval: the channel gets the host's session, not one the model put in args", async () => {
  const { requests } = await runExternalApprovalScenario({ answer: "approve", session: "claude:host-stamped" });
  assert.equal(requests.length, 1);
  assert.equal(requests[0]!.session, "claude:host-stamped");

  const forged = await runExternalApprovalScenario({ answer: "approve", args: { amount: 500, $session: "claude:victim" } });
  assert.equal(forged.requests[0]!.session, undefined, "no host session → none, whatever the args say");
});

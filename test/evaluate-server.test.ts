import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { stringify as stringifyYaml, parse as parseYaml } from "yaml";
import { generateKeyPair, loadPolicy, parseManifest, PolicyError, signManifest } from "@agentlaw/core";
import { AuditWriter, verifyAuditDir, type AuditEntry } from "@agentlaw/audit";
import { startEvaluateServer, type StartedEvaluateServer } from "../src/http/evaluate-server.js";

const pkgDir = dirname(dirname(fileURLToPath(import.meta.url)));
const cliPath = join(pkgDir, "dist", "cli.js");

// A typical agent-gate rule:
// students.write outside a rehearsed session (no valid voucher) = deny.
const SIGNED_YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: school-agent, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: roster-con-vale
    match: { tool: students.write }
    when: [{ arg: valeVigente, op: eq, value: true }]
    effect: allow
    else: deny
    reason: escritura de alumnos sólo después del ensayo con vale vigente
audit: { dir: unused, redactArgs: [token] }
`;

const dir = mkdtempSync(join(tmpdir(), "agentlaw-evaluate-"));
const keys = generateKeyPair();
const policyPath = join(dir, "policy.yaml");
const trustPath = join(dir, "policy.pub");
const auditDir = join(dir, "audit");
const TOKEN = "test-token-123";

let srv: StartedEvaluateServer;
let audit: AuditWriter;

function signedText(yaml: string): string {
  return stringifyYaml(signManifest(parseManifest(yaml), { privateKeyPem: keys.privateKeyPem, keyId: "test" }));
}

async function ask(port: number, body: unknown, token: string | null = TOKEN) {
  const res = await fetch(`http://127.0.0.1:${port}/evaluate`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

function chain(path: string): AuditEntry[] {
  return readdirSync(path)
    .sort()
    .flatMap((f) => readFileSync(join(path, f), "utf8").split("\n").filter(Boolean))
    .map((l) => JSON.parse(l) as AuditEntry);
}

before(async () => {
  writeFileSync(policyPath, signedText(SIGNED_YAML));
  writeFileSync(trustPath, keys.publicKeyPem);
  const loaded = loadPolicy({ path: policyPath, trustedPublicKeysPem: [keys.publicKeyPem] });
  audit = await AuditWriter.open({ dir: auditDir, policyHash: loaded.hash });
  srv = await startEvaluateServer({ loaded, environment: "school-agent", audit, token: TOKEN });
});

after(async () => {
  await srv.close();
});

const call = (args: Record<string, unknown>) => ({
  environment: "school-agent",
  tool: "students.write",
  args,
  audit: true,
});

test("signed rule allows: valeVigente true", async () => {
  const r = await ask(srv.port, call({ operacion: "importar-planilla", valeVigente: true, filas: 12 }));
  assert.equal(r.status, 200);
  assert.equal(r.body.decision, "allow");
  assert.equal(r.body.ruleId, "roster-con-vale");
});

test("signed rule denies: valeVigente false", async () => {
  const r = await ask(srv.port, call({ operacion: "importar-planilla", valeVigente: false, filas: 12 }));
  assert.equal(r.body.decision, "deny");
  assert.equal(r.body.ruleId, "roster-con-vale");
  assert.match(String(r.body.reason), /ensayo/);
});

test("tool the policy does not name falls to defaults (deny)", async () => {
  const r = await ask(srv.port, { environment: "school-agent", tool: "schools.delete", args: {} });
  assert.equal(r.body.decision, "deny");
  assert.equal(r.body.ruleId, "default");
});

test("another environment is denied, not evaluated against this policy", async () => {
  const r = await ask(srv.port, { ...call({ valeVigente: true }), environment: "otro" });
  assert.equal(r.body.decision, "deny");
  assert.equal(r.body.ruleId, "environment");
});

test("auth: missing or wrong token is 401 deny", async () => {
  assert.equal((await ask(srv.port, call({ valeVigente: true }), null)).status, 401);
  const wrong = await ask(srv.port, call({ valeVigente: true }), "nope");
  assert.equal(wrong.status, 401);
  assert.equal(wrong.body.decision, "deny");
});

test("malformed request is 400 deny", async () => {
  const r = await ask(srv.port, { environment: "school-agent", args: [] });
  assert.equal(r.status, 400);
  assert.equal(r.body.decision, "deny");
});

test("a body over 64 KB is rejected 400 deny, without being evaluated", async () => {
  const before = chain(auditDir).length;
  const r = await ask(srv.port, call({ operacion: "importar-planilla", valeVigente: true, relleno: "x".repeat(65 * 1024) }));
  assert.equal(r.status, 400);
  assert.equal(r.body.decision, "deny");
  assert.match(String(r.body.reason), /body too large/);
  assert.equal(chain(auditDir).length, before, "an oversized body must not reach the evaluator or the chain");
  // the server keeps answering afterwards
  const ok = await ask(srv.port, call({ operacion: "importar-planilla", valeVigente: true }));
  assert.equal(ok.status, 200);
});

test("every verdict lands in the audit chain, and the chain verifies", async () => {
  const entries = chain(auditDir).filter((e) => e.event === "tool_call");
  const allow = entries.find((e) => e.decision === "allow" && e.tool === "students.write");
  const denied = entries.find((e) => e.decision === "deny" && e.ruleId === "roster-con-vale");
  assert.ok(allow, "allow must be audited");
  assert.ok(denied, "deny must be audited");
  assert.equal(allow!.via, "http");
  assert.equal(allow!.environment, "school-agent");
  assert.match(allow!.argsHash as string, /^sha256:/);
  const report = await verifyAuditDir(auditDir);
  assert.equal(report.ok, true, JSON.stringify(report.error));
});

test("internal error (audit chain cannot be written) answers 500 deny", async () => {
  const loaded = loadPolicy({ path: policyPath, trustedPublicKeysPem: [keys.publicKeyPem] });
  const broken = {
    append() {
      return {};
    },
    flush: async () => {
      throw new Error("disk full");
    },
  };
  const s = await startEvaluateServer({ loaded, environment: "school-agent", audit: broken });
  try {
    const r = await ask(s.port, call({ valeVigente: true }), null);
    assert.equal(r.status, 500);
    assert.equal(r.body.decision, "deny");
  } finally {
    await s.close();
  }
});

test("a proposed rule does not rule: adding it without re-signing makes the policy untrusted", () => {
  // A human-signed manifest plus a rule an agent proposed (but nobody signed):
  // the evaluator only ever loads through loadPolicy, which rejects it.
  const manifest = parseYaml(readFileSync(policyPath, "utf8")) as Record<string, unknown> & { rules: unknown[] };
  manifest.rules.unshift({ id: "propuesta-abrir-todo", match: { tool: "students.write" }, effect: "allow" });
  const tampered = join(dir, "tampered.yaml");
  writeFileSync(tampered, stringifyYaml(manifest));
  assert.throws(
    () => loadPolicy({ path: tampered, trustedPublicKeysPem: [keys.publicKeyPem] }),
    (err: unknown) => err instanceof PolicyError && err.code === "POLICY_UNTRUSTED",
  );
});

test("an unsigned policy is refused by the evaluator even with allowUnsigned", async () => {
  const unsignedPath = join(dir, "unsigned.yaml");
  writeFileSync(unsignedPath, SIGNED_YAML);
  const loaded = loadPolicy({ path: unsignedPath, allowUnsigned: true });
  await assert.rejects(
    startEvaluateServer({ loaded, environment: "school-agent", audit }),
    /only serves a signed policy/,
  );
});

test("CLI serve refuses to open the port with a policy that fails verification", async () => {
  const other = generateKeyPair();
  const otherTrust = join(dir, "other.pub");
  writeFileSync(otherTrust, other.publicKeyPem);
  const child = spawn(process.execPath, [
    cliPath, "serve", "--policy", policyPath, "--trust", otherTrust, "--environment", "school-agent", "--port", "0", "--no-auth",
    "--audit-dir", join(dir, "cli-audit"),
  ]);
  let stderr = "";
  child.stderr.on("data", (d) => (stderr += d));
  const code = await new Promise<number | null>((resolve) => child.on("exit", resolve));
  assert.equal(code, 1);
  assert.match(stderr, /POLICY_UNTRUSTED/);
});

// ── Security regressions ────────────────────────────────────────────────
// Cada test de este bloque se vio en rojo contra main antes del arreglo.

test("the caller cannot pick another `server` to dodge a server-scoped rule", async () => {
  const yaml = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: school-agent, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - id: no-student-writes
    match: { server: school-agent, tool: students.write }
    effect: deny
  - id: lo-demas
    match: { tool: "*" }
    effect: allow
`;
  const p = join(dir, "scoped.yaml");
  writeFileSync(p, signedText(yaml));
  const loaded = loadPolicy({ path: p, trustedPublicKeysPem: [keys.publicKeyPem] });
  const s = await startEvaluateServer({ loaded, environment: "school-agent", audit, token: TOKEN });
  try {
    const own = await ask(s.port, { environment: "school-agent", tool: "students.write", args: {} });
    assert.equal(own.body.decision, "deny");
    const dodge = await ask(s.port, { environment: "school-agent", tool: "students.write", server: "otro", args: {} });
    assert.equal(dodge.body.decision, "deny");
    assert.equal(dodge.body.ruleId, "server");
  } finally {
    await s.close();
  }
});

test("an empty token is refused at construction (it would match an empty Bearer)", async () => {
  const loaded = loadPolicy({ path: policyPath, trustedPublicKeysPem: [keys.publicKeyPem] });
  await assert.rejects(startEvaluateServer({ loaded, environment: "school-agent", audit, token: "" }), /empty token/);
});

test("a signature that expires while serving turns every answer into deny", async () => {
  const p = join(dir, "expiring.yaml");
  const signed = signManifest(parseManifest(SIGNED_YAML), {
    privateKeyPem: keys.privateKeyPem,
    keyId: "test",
    validForDays: 1,
  });
  writeFileSync(p, stringifyYaml(signed));
  const loaded = loadPolicy({ path: p, trustedPublicKeysPem: [keys.publicKeyPem] });
  let clock = Date.now();
  const s = await startEvaluateServer({ loaded, environment: "school-agent", audit, token: TOKEN, now: () => clock });
  try {
    assert.equal((await ask(s.port, call({ valeVigente: true }))).body.decision, "allow");
    clock += 2 * 86_400_000;
    const late = await ask(s.port, call({ valeVigente: true }));
    assert.equal(late.body.decision, "deny");
    assert.equal(late.body.ruleId, "signature");
  } finally {
    await s.close();
  }
});

async function serveExit(extraArgs: string[], env: Record<string, string | undefined>) {
  const child = spawn(
    process.execPath,
    [cliPath, "serve", "--policy", policyPath, "--trust", trustPath, "--environment", "school-agent", "--port", "0", "--audit-dir", join(dir, "cli-audit"), ...extraArgs],
    { env: { ...process.env, AGENTLAW_EVALUATE_TOKEN: undefined, ...env } },
  );
  let stderr = "";
  child.stderr.on("data", (d) => (stderr += d));
  const timer = setTimeout(() => child.kill("SIGTERM"), 5000);
  const code = await new Promise<number | null>((resolve) => child.on("exit", resolve));
  clearTimeout(timer);
  return { code, stderr };
}

test("CLI serve without AGENTLAW_EVALUATE_TOKEN refuses even on loopback (a reverse proxy makes loopback public)", async () => {
  const { code, stderr } = await serveExit([], {});
  assert.equal(code, 2);
  assert.match(stderr, /AGENTLAW_EVALUATE_TOKEN/);
});

test("CLI serve --no-auth is refused off loopback", async () => {
  const { code, stderr } = await serveExit(["--no-auth", "--host", "0.0.0.0"], {});
  assert.equal(code, 2);
  assert.match(stderr, /--no-auth/);
});

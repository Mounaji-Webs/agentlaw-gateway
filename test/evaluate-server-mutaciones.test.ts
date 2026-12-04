// Mutantes de evaluate-server.ts que la suite anterior dejaba vivos
// (mutar-con-tope.mjs). El id del mutante va entre corchetes.
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { generateKeyPair, loadPolicy, parseManifest, signManifest } from "@agentlaw/core";
import { AuditWriter } from "@agentlaw/audit";
import { stringify as stringifyYaml } from "yaml";
import { startEvaluateServer, type StartedEvaluateServer } from "../src/http/evaluate-server.js";

const YAML = `
apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata: { name: mut, version: 1.0.0 }
defaults: { effect: deny }
rules:
  - { id: ok, match: { tool: students.write }, effect: allow }
audit: { dir: unused, redactArgs: [token] }
`;
const dir = mkdtempSync(join(tmpdir(), "agentlaw-evaluate-mut-"));
const keys = generateKeyPair();
const policyPath = join(dir, "policy.yaml");
const auditDir = join(dir, "audit");
const TOKEN = "test-token-123";
let srv: StartedEvaluateServer;
let hash: string;

function chain(): Array<Record<string, unknown>> {
  return readdirSync(auditDir)
    .sort()
    .flatMap((f) => readFileSync(join(auditDir, f), "utf8").split("\n").filter(Boolean))
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

before(async () => {
  const { writeFileSync } = await import("node:fs");
  writeFileSync(policyPath, stringifyYaml(signManifest(parseManifest(YAML), { privateKeyPem: keys.privateKeyPem, keyId: "test" })));
  const loaded = loadPolicy({ path: policyPath, trustedPublicKeysPem: [keys.publicKeyPem] });
  hash = loaded.hash;
  const audit = await AuditWriter.open({ dir: auditDir, policyHash: loaded.hash });
  srv = await startEvaluateServer({ loaded, environment: "env", audit, token: TOKEN });
});
after(async () => {
  await srv.close();
});

async function raw(path: string, init: { method?: string; body?: string; token?: string | null } = {}) {
  const token = init.token === undefined ? TOKEN : init.token;
  const res = await fetch(`http://127.0.0.1:${srv.port}${path}`, {
    method: init.method ?? "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    ...(init.body !== undefined ? { body: init.body } : {}),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}
const ask = (body: unknown, token?: string | null) => raw("/evaluate", { body: JSON.stringify(body), ...(token !== undefined ? { token } : {}) });
const good = { environment: "env", tool: "students.write", args: {} };

test("[S02] el tope de body es inclusivo: 64 KB exactos pasan, 64 KB + 1 no", async () => {
  const MAX = 64 * 1024;
  const armar = (bytes: number) => {
    const base = JSON.stringify({ ...good, args: { r: "" } });
    return JSON.stringify({ ...good, args: { r: "x".repeat(bytes - base.length) } });
  };
  const justo = armar(MAX);
  assert.equal(Buffer.byteLength(justo), MAX);
  assert.equal((await raw("/evaluate", { body: justo })).status, 200);
  const pasado = armar(MAX + 1);
  assert.equal(Buffer.byteLength(pasado), MAX + 1);
  assert.equal((await raw("/evaluate", { body: pasado })).status, 400);
});

test("[S07] un token del mismo largo pero distinto se rechaza", async () => {
  const r = await ask(good, "X".repeat(TOKEN.length));
  assert.equal(r.status, 401);
  assert.equal(r.body.decision, "deny");
});

test("[S37] un pedido sin autorización no se evalúa ni deja entrada en la cadena", async () => {
  const antes = chain().length;
  const r = await ask({ ...good, args: { marca: "sin-auth" } }, null);
  assert.equal(r.status, 401);
  assert.equal(chain().length, antes, "un 401 no puede llegar al evaluador ni al audit");
});

test("[S18] sólo POST evalúa: GET /evaluate es 405 deny", async () => {
  const r = await raw("/evaluate", { method: "GET" });
  assert.equal(r.status, 405);
  assert.equal(r.body.decision, "deny");
});

test("[S19] la query string no cambia la ruta", async () => {
  const r = await raw("/evaluate?x=1", { body: JSON.stringify(good) });
  assert.equal(r.status, 200);
  assert.equal(r.body.decision, "allow");
});

test("[S20 S35] /health es sólo GET y cualquier otra ruta es 404 deny", async () => {
  assert.equal((await raw("/health", { method: "POST", body: "{}" })).status, 404);
  const r = await raw("/otra", { body: "{}" });
  assert.equal(r.status, 404);
  assert.equal(r.body.decision, "deny");
});

test("[S22] el audit guarda los args redactados, no el secreto", async () => {
  await ask({ ...good, args: { token: "SECRETO-123", visible: "v" } });
  const entry = chain().filter((e) => e.event === "tool_call").at(-1)!;
  assert.doesNotMatch(JSON.stringify(entry), /SECRETO-123/);
  assert.match(JSON.stringify(entry), /"visible":"v"/);
});

test("[S28 S29 S30 S31 S32] cuerpo mal formado: 400 deny", async () => {
  const casos: unknown[] = [
    [good],
    { ...good, environment: "" },
    { ...good, tool: "" },
    { ...good, server: 5 },
    { ...good, args: [1] },
    { ...good, args: "x" },
  ];
  for (const body of casos) {
    const r = await ask(body);
    assert.equal(r.status, 400, JSON.stringify(body));
    assert.equal(r.body.decision, "deny");
  }
});

test("[S34] cada respuesta trae el hash de la política que decidió", async () => {
  const r = await ask(good);
  assert.equal(r.body.policyHash, hash);
});

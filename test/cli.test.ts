import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
// Exercises the BUILT cli (dist/) — same artifact the published bin points at.
const pkgDir = dirname(dirname(fileURLToPath(import.meta.url)));
const cliPath = join(pkgDir, "dist", "cli.js");

interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

async function cli(args: string[], cwd: string): Promise<CliResult> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [cliPath, ...args], {
      cwd,
      env: { ...process.env },
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const failure = err as { code?: number; stdout?: string; stderr?: string };
    return { code: failure.code ?? 1, stdout: failure.stdout ?? "", stderr: failure.stderr ?? "" };
  }
}

// `wizard` is interactive (node:readline/promises over plain stdin — safe
// here, unlike the running gateway, since the wizard isn't sharing stdio
// with an MCP pipe). Uses `spawn`, not `execFile`, to feed staged answers.
async function runWizard(dirArg: string, cwd: string, answers: string[]): Promise<CliResult> {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [cliPath, "wizard", dirArg], {
      cwd,
      env: { ...process.env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
    child.on("close", (code) => resolvePromise({ code: code ?? 1, stdout, stderr }));
    child.stdin.write(answers.map((line) => line + "\n").join(""));
    child.stdin.end();
  });
}

test("wizard: payments template generates a signed, escalating policy", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-wizard-pay-"));
  const wizard = await runWizard(dir, dir, ["1", "250", "3"]);
  assert.equal(wizard.code, 0, wizard.stderr);
  assert.match(wizard.stderr, /policy:.*policy\.yaml \(signed, keyId=wizard\)/);

  const verify = await cli(["verify", "policy.yaml", "--trust", "policy.pub"], dir);
  assert.equal(verify.code, 0, verify.stderr);
  assert.match(verify.stdout, /VALID keyId=wizard/);

  const policyText = readFileSync(join(dir, "policy.yaml"), "utf8");
  assert.match(policyText, /value: 250/);
  assert.match(policyText, /max: 3/);
  assert.match(policyText, /onExceeded: approve/);
  assert.match(policyText, /mode: terminal/);

  // no unwired-approve warning: the wizard's own template configures the channel
  const validate = await cli(["validate", "policy.yaml"], dir);
  assert.equal(validate.code, 0, validate.stderr);
  assert.doesNotMatch(validate.stderr, /no approval channel is configured/);
});

test("wizard: filesystem template generates a signed sandbox policy with a custom root", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-wizard-fs-"));
  const wizard = await runWizard(dir, dir, ["2", "/custom/sandbox/"]);
  assert.equal(wizard.code, 0, wizard.stderr);

  const verify = await cli(["verify", "policy.yaml", "--trust", "policy.pub"], dir);
  assert.equal(verify.code, 0, verify.stderr);

  const policyText = readFileSync(join(dir, "policy.yaml"), "utf8");
  assert.match(policyText, /\^\/custom\/sandbox\//);
  assert.match(policyText, /tool: shell/);
});

test("wizard: blank starter falls back to the same template as `init`, still auto-signed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-wizard-blank-"));
  const wizard = await runWizard(dir, dir, ["3"]);
  assert.equal(wizard.code, 0, wizard.stderr);

  const verify = await cli(["verify", "policy.yaml", "--trust", "policy.pub"], dir);
  assert.equal(verify.code, 0, verify.stderr);

  // an approve rule with no channel configured must warn loudly, not fail silently
  const validate = await cli(["validate", "policy.yaml"], dir);
  assert.equal(validate.code, 0, validate.stderr);
  assert.match(validate.stderr, /no approval channel is configured/);
});

test("wizard: refuses to overwrite an existing policy.yaml", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-wizard-overwrite-"));
  writeFileSync(join(dir, "policy.yaml"), "placeholder");
  const wizard = await runWizard(dir, dir, ["3"]);
  assert.equal(wizard.code, 1);
  assert.match(wizard.stderr, /refusing to overwrite/);
});

test("full CLI lifecycle: init → sign → verify → explain → tamper rejected", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-cli-"));

  const init = await cli(["init", dir], dir);
  assert.equal(init.code, 0, init.stderr);

  const unsignedValidate = await cli(["validate", "policy.yaml"], dir);
  assert.equal(unsignedValidate.code, 0);
  assert.match(unsignedValidate.stderr, /unsigned/);

  const sign = await cli(
    ["sign", "policy.yaml", "--key", "policy.key", "--key-id", "cli-test"],
    dir,
  );
  assert.equal(sign.code, 0, sign.stderr);
  assert.match(sign.stdout, /^sha256:/);

  const verify = await cli(["verify", "policy.yaml", "--trust", "policy.pub"], dir);
  assert.equal(verify.code, 0, verify.stderr);
  assert.match(verify.stdout, /VALID keyId=cli-test/);

  // explain: read allowed, delete forbidden (exit 1)
  const explainAllow = await cli(
    ["explain", "policy.yaml", "--tool", "read_file", "--trust", "policy.pub"],
    dir,
  );
  assert.equal(explainAllow.code, 0, explainAllow.stderr);
  assert.match(explainAllow.stdout, /"decision": "allow"/);

  const explainDeny = await cli(
    ["explain", "policy.yaml", "--tool", "delete_file", "--trust", "policy.pub"],
    dir,
  );
  assert.equal(explainDeny.code, 1);
  assert.match(explainDeny.stdout, /"effect": "forbid"/);

  // flip one byte of policy content => fail-closed everywhere
  const policyPath = join(dir, "policy.yaml");
  writeFileSync(policyPath, readFileSync(policyPath, "utf8").replace("read_*", "raed_*"));
  const tamperedVerify = await cli(["verify", "policy.yaml", "--trust", "policy.pub"], dir);
  assert.equal(tamperedVerify.code, 1);
  assert.match(tamperedVerify.stderr, /rejected/);

  const tamperedExplain = await cli(
    ["explain", "policy.yaml", "--tool", "read_file", "--trust", "policy.pub"],
    dir,
  );
  assert.equal(tamperedExplain.code, 1);
  assert.match(tamperedExplain.stderr, /POLICY_UNTRUSTED/);
});

test("audit verify reports intact and broken chains", async () => {
  const dir = mkdtempSync(join(tmpdir(), "agentlaw-cli-audit-"));
  const { AuditWriter } = await import("@agentlaw/audit");
  const writer = await AuditWriter.open({ dir, policyHash: "sha256:" + "a".repeat(64) });
  writer.append("tool_call", { tool: "read_file", decision: "allow" });
  writer.append("tool_call", { tool: "write_file", decision: "deny" });
  await writer.flush();

  const ok = await cli(["audit", "verify", dir], dir);
  assert.equal(ok.code, 0, ok.stderr);
  assert.match(ok.stdout, /chain intact/);

  const file = join(dir, "audit-000001.jsonl");
  const lines = readFileSync(file, "utf8").split("\n");
  lines[1] = lines[1]!.replace("read_file", "write_file");
  writeFileSync(file, lines.join("\n"));

  const broken = await cli(["audit", "verify", dir], dir);
  assert.equal(broken.code, 1);
  assert.match(broken.stderr, /chain BROKEN at audit-000001\.jsonl:2/);
});

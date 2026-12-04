#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import readline from "node:readline";
import { stringify as stringifyYaml } from "yaml";
import {
  generateKeyPair,
  lintManifest,
  loadPolicy,
  parseManifest,
  parseManifestWithSource,
  policyHash,
  PolicyError,
  signManifest,
  verifyParsedManifest,
  evaluate,
  type DelegationRevocation,
  type EvalContext,
  type PolicyManifest,
} from "@agentlaw/core";
import { AuditWriter, verifyAuditDir } from "@agentlaw/audit";
import {
  publishEnvironment,
  resolveConfig as resolveSupabaseConfig,
  SupabaseAgentLawSink,
  SupabaseApprovalChannel,
} from "@agentlaw/sink-supabase";
import { runGateway, type GatewayOptions } from "./proxy/facade.js";
import { githubPrFacts } from "./proxy/facts.js";
import { startEvaluateServer } from "./http/evaluate-server.js";

const USAGE = `agentlaw — deterministic security contract for AI agents

Usage:
  agentlaw [run] --policy <file> --trust <pub.pem> [--server-name <n>] [--audit-dir <dir>] [--session <id>]
                 [--environment <name>] [--facts github-pr] -- <server command...>
                                                     run the MCP policy gateway. --environment
                                                     names this gateway to the Supabase console
                                                     (AGENTLAW_SUPABASE_URL/_KEY) and is required
                                                     for approvals.mode:external to reach a human
                                                     on another device; defaults to --server-name.
                                                     --facts github-pr resolves $prBase/$baseMismatch
                                                     from GitHub (AGENTLAW_GITHUB_TOKEN|GITHUB_TOKEN)
                                                     before each evaluation: the PR's real base.
  agentlaw serve --policy <file> --trust <pub.pem> --environment <name> [--port 4950] [--host 127.0.0.1]
                [--server-name <n>] [--audit-dir <dir>] [--no-auth] [--require-expiry]
                                                     HTTP evaluator: POST /evaluate {environment, tool, args}
                                                     -> {decision, ruleId, reason?}. Signed policy only; every
                                                     verdict is audited before it is answered. Callers present
                                                     AGENTLAW_EVALUATE_TOKEN as a Bearer token; without it serve
                                                     refuses to start (a reverse proxy makes loopback public).
                                                     --no-auth opts out, and only on a loopback --host.
                                                     --require-expiry refuses a signature without expiresAt.
  agentlaw init [dir]                              scaffold policy.yaml + keys
  agentlaw wizard [dir]                            interactive: pick a use-case template,
                                                       generate + sign a policy from it
  agentlaw validate <policy> [--trust <pub.pem>]   schema + signature check
  agentlaw hash <policy>                           print the policy hash
  agentlaw keygen [--out-dir <dir>] [--name <n>]   generate an ed25519 keypair
  agentlaw sign <policy> --key <priv.pem> --key-id <id> [--out <file>]
  agentlaw verify <policy> --trust <pub.pem> [--trust <pub2.pem> ...]
  agentlaw explain <policy> --tool <name> [--server <s>] [--args <json>] [--allow-unsigned]
                                                     [--now <iso|epoch-ms>] [--session-age <ms>]  probe time-based rules

  run, serve, validate, verify and explain take --revocations <file>: a JSON array of
  {"kid": "...", "revokedAt": "<ISO>"} — delegated signing keys that were revoked.
  NOTHING a revoked key signed verifies, before or after revokedAt.
  agentlaw audit verify <dir>                      verify the audit hash chain

Diagnostics go to stderr; results go to stdout. Exit code 0 = OK, 1 = rejected/broken, 2 = usage error.`;

function log(message: string): void {
  process.stderr.write(message + "\n");
}

function out(message: string): void {
  process.stdout.write(message + "\n");
}

function fail(message: string, code = 1): never {
  log(`error: ${message}`);
  process.exit(code);
}

function readManifestFile(path: string): PolicyManifest {
  return parseManifest(readFileSync(path, "utf8"));
}

function readTrust(paths: string[]): string[] {
  return paths.map((path) => readFileSync(path, "utf8"));
}

/**
 * `--revocations <file>`: las llaves delegadas dadas de baja. Sin este flag la
 * protección de `checkDelegation` (signing.ts) no la usaba ningún comando y una
 * política firmada por una llave revocada arrancaba igual. Un archivo ilegible o con otra forma corta el arranque: una
 * lista de bajas que no se pudo leer no puede leerse como "no hay bajas".
 */
function readRevocations(path: string | undefined): { revocations?: DelegationRevocation[] } {
  if (path === undefined) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    fail(`--revocations: cannot read ${path} as JSON (${(err as Error).message})`, 2);
  }
  if (!Array.isArray(parsed)) fail("--revocations: expected a JSON array of {kid, revokedAt}", 2);
  const revocations = (parsed as unknown[]).map((r, i) => {
    const o = r as Record<string, unknown> | null;
    if (!o || typeof o !== "object" || typeof o.kid !== "string" || !o.kid || typeof o.revokedAt !== "string") {
      fail(`--revocations: entry ${i} must be {"kid": string, "revokedAt": string}`, 2);
    }
    return { kid: o.kid, revokedAt: o.revokedAt };
  });
  return { revocations };
}

function cmdValidate(args: string[]): void {
  const { values, positionals } = parseArgs({
    args,
    options: { trust: { type: "string", multiple: true }, revocations: { type: "string" } },
    allowPositionals: true,
  });
  const policyPath = positionals[0] ?? fail("validate: missing <policy>", 2);
  const parsed = parseManifestWithSource(readFileSync(policyPath, "utf8"));
  const { manifest } = parsed;

  for (const warning of lintManifest(manifest)) log(`warning: ${warning}`);

  if (values.trust && values.trust.length > 0) {
    const { result } = verifyParsedManifest(parsed, { trustedPublicKeysPem: readTrust(values.trust), ...readRevocations(values.revocations) });
    if (!result.valid) fail(`signature rejected: ${result.reason}`);
    log(`signature: valid (keyId=${result.keyId})`);
  }

  out(`OK ${manifest.metadata.name}@${manifest.metadata.version} rules=${manifest.rules.length} hash=${policyHash(manifest)}`);
}

function cmdHash(args: string[]): void {
  const path = args[0] ?? fail("hash: missing <policy>", 2);
  out(policyHash(readManifestFile(path)));
}

function cmdKeygen(args: string[]): void {
  const { values } = parseArgs({
    args,
    options: {
      "out-dir": { type: "string", default: "." },
      name: { type: "string", default: "agentlaw" },
    },
  });
  const dir = resolve(values["out-dir"]!);
  mkdirSync(dir, { recursive: true });
  const privatePath = join(dir, `${values.name}.key`);
  const publicPath = join(dir, `${values.name}.pub`);
  if (existsSync(privatePath)) fail(`refusing to overwrite existing key: ${privatePath}`);

  const keys = generateKeyPair();
  writeFileSync(privatePath, keys.privateKeyPem, { mode: 0o600 });
  writeFileSync(publicPath, keys.publicKeyPem);
  log(`private key: ${privatePath}  (keep it OFF the machine where agents run)`);
  log(`public key:  ${publicPath}   (pass to the gateway via --trust)`);
}

function cmdSign(args: string[]): void {
  const { values, positionals } = parseArgs({
    args,
    options: {
      key: { type: "string" },
      "key-id": { type: "string" },
      out: { type: "string" },
    },
    allowPositionals: true,
  });
  const policyPath = positionals[0] ?? fail("sign: missing <policy>", 2);
  if (!values.key) fail("sign: --key <private.pem> is required", 2);
  if (!values["key-id"]) fail("sign: --key-id <id> is required", 2);

  const manifest = readManifestFile(policyPath);
  delete manifest.signature; // re-signing replaces any previous signature
  const signed = signManifest(manifest, {
    privateKeyPem: readFileSync(values.key, "utf8"),
    keyId: values["key-id"],
  });
  const target = values.out ?? policyPath;
  writeFileSync(target, stringifyYaml(signed));
  log(`signed ${target} (keyId=${values["key-id"]})`);
  out(policyHash(signed));
}

function cmdVerify(args: string[]): void {
  const { values, positionals } = parseArgs({
    args,
    options: { trust: { type: "string", multiple: true }, revocations: { type: "string" } },
    allowPositionals: true,
  });
  const policyPath = positionals[0] ?? fail("verify: missing <policy>", 2);
  if (!values.trust || values.trust.length === 0) fail("verify: at least one --trust <pub.pem> is required", 2);

  const parsed = parseManifestWithSource(readFileSync(policyPath, "utf8"));
  const { result, signedForm } = verifyParsedManifest(parsed, { trustedPublicKeysPem: readTrust(values.trust), ...readRevocations(values.revocations) });
  if (!result.valid) fail(`signature rejected: ${result.reason}`);
  out(`VALID keyId=${result.keyId} hash=${policyHash(signedForm)}`);
}

function cmdExplain(args: string[]): void {
  const { values, positionals } = parseArgs({
    args,
    options: {
      tool: { type: "string" },
      server: { type: "string" },
      args: { type: "string" },
      now: { type: "string" },
      "session-age": { type: "string" },
      trust: { type: "string", multiple: true },
      revocations: { type: "string" },
      "allow-unsigned": { type: "boolean", default: false },
    },
    allowPositionals: true,
  });
  const policyPath = positionals[0] ?? fail("explain: missing <policy>", 2);
  if (!values.tool) fail("explain: --tool <name> is required", 2);

  const loaded = loadPolicy({
    ...readRevocations(values.revocations),
    path: policyPath,
    trustedPublicKeysPem: values.trust ? readTrust(values.trust) : [],
    allowUnsigned: values["allow-unsigned"],
  });
  if (loaded.unsigned) log("warning: evaluating an UNSIGNED policy (--allow-unsigned)");

  let callArgs: Record<string, unknown> | undefined;
  if (values.args) {
    try {
      callArgs = JSON.parse(values.args) as Record<string, unknown>;
    } catch {
      fail("explain: --args must be valid JSON", 2);
    }
    // Un array, null o un escalar no son los args de una tool: el motor los
    // trataría como objeto vacío y el veredicto explicaría otra llamada.
    if (callArgs === null || typeof callArgs !== "object" || Array.isArray(callArgs)) {
      fail("explain: --args must be a JSON object", 2);
    }
  }

  // `--now` accepts an ISO instant or epoch ms; defaults to the real clock.
  // `--session-age <ms>` sets how long the session has run, so `$sessionAgeMs`
  // rules and validity windows can be probed deterministically.
  let now = Date.now();
  if (values.now !== undefined) {
    const parsed = /^\d+$/.test(values.now) ? Number(values.now) : Date.parse(values.now);
    if (Number.isNaN(parsed)) fail("explain: --now must be epoch ms or an ISO-8601 instant", 2);
    now = parsed;
  }
  let context: EvalContext = {};
  if (values["session-age"] !== undefined) {
    const ageMs = Number(values["session-age"]);
    if (!Number.isFinite(ageMs) || ageMs < 0) fail("explain: --session-age must be a non-negative number of ms", 2);
    context = { sessionStartedAt: now - ageMs };
  }

  const verdict = evaluate(
    loaded.compiled,
    {
      tool: values.tool,
      ...(values.server !== undefined ? { server: values.server } : {}),
      ...(callArgs !== undefined ? { args: callArgs } : {}),
    },
    now,
    context,
  );
  out(JSON.stringify({ policy: loaded.hash, ...verdict }, null, 2));
  process.exitCode = verdict.decision === "deny" ? 1 : 0;
}

async function cmdAudit(args: string[]): Promise<void> {
  const [sub, dir] = args;
  if (sub !== "verify" || !dir) fail("usage: agentlaw audit verify <dir>", 2);
  const report = await verifyAuditDir(dir);
  // Un directorio mal escrito, o una cadena borrada entera, daba "OK 0
  // entries — chain intact": exit 0 sobre nada. Sin archivos no hay cadena
  // que declarar intacta.
  if (report.ok && report.files.length === 0) fail(`no audit files in ${dir} — nothing to verify (wrong path, or the chain was deleted)`);
  if (report.ok) {
    out(`OK ${report.entries} entries across ${report.files.length} file(s) — chain intact`);
    return;
  }
  const err = report.error!;
  fail(`chain BROKEN at ${err.file}:${err.line}${err.seq !== undefined ? ` (seq ${err.seq})` : ""} — ${err.reason}`);
}

const EXAMPLE_POLICY = `apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata:
  name: my-agent-policy
  version: 0.1.0
  description: Starter policy — reads allowed, writes need approval, everything else denied.
defaults:
  effect: deny
rules:
  - id: reads
    match: { tool: ["read_*", "list_*", "get_*", "search_*"] }
    effect: allow
  - id: writes-need-approval
    match: { tool: ["write_*", "edit_*", "create_*", "move_*"] }
    effect: approve
    reason: write operations require human approval
  - id: no-delete
    match: { tool: ["delete_*", "remove_*"] }
    effect: forbid
    reason: destructive operations are forbidden by policy
limits:
  - { match: { tool: "*" }, max: 120, per: 1m }
`;

function cmdInit(args: string[]): void {
  const dir = resolve(args[0] ?? ".");
  mkdirSync(dir, { recursive: true });
  const policyPath = join(dir, "policy.yaml");
  if (existsSync(policyPath)) fail(`refusing to overwrite existing ${policyPath}`);
  writeFileSync(policyPath, EXAMPLE_POLICY);
  cmdKeygen(["--out-dir", dir, "--name", "policy"]);
  log(`policy: ${policyPath}`);
  log("");
  log("next steps:");
  log(`  1. edit ${policyPath} to match your tools`);
  log(`  2. agentlaw sign ${policyPath} --key ${join(dir, "policy.key")} --key-id my-key`);
  log(`  3. wrap your MCP server:`);
  log(`     npx @agentlaw/gateway --policy policy.yaml --trust policy.pub -- <your MCP server command>`);
}

function paymentsPolicy(params: { approveAbove: number; hourlyLimit: number }): string {
  return `apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata:
  name: payments-policy
  version: 0.1.0
  description: Payments — auto-approve below a threshold, human approval above it and after too many calls in an hour.
defaults:
  effect: deny
rules:
  - id: pay-decision
    match: { tool: create_payment }
    when:
      - { arg: amount, op: gte, value: ${params.approveAbove} }
    effect: approve
    else: allow
    reason: payments under ${params.approveAbove} clear automatically
limits:
  - id: pay-hourly
    match: { tool: create_payment }
    max: ${params.hourlyLimit}
    per: 1h
    onExceeded: approve
approvals:
  mode: terminal
  timeoutMs: 300000
`;
}

function filesystemPolicy(params: { sandboxRoot: string }): string {
  const escaped = params.sandboxRoot.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return `apiVersion: agentlaw/v1alpha1
kind: PolicyManifest
metadata:
  name: filesystem-policy
  version: 0.1.0
  description: Filesystem agent — sandboxed writes, shell forbidden.
defaults:
  effect: deny
rules:
  - id: fs-write-sandbox
    match: { tool: [write_file, edit_file] }
    when:
      - { arg: path, op: matches, value: "^${escaped}" }
    effect: allow
    else: deny
    reason: writes only inside the sandbox
  - id: shell-forbidden
    match: { tool: shell }
    effect: forbid
    reason: shell execution is never allowed
`;
}

async function cmdWizard(args: string[]): Promise<void> {
  const dir = resolve(args[0] ?? ".");
  mkdirSync(dir, { recursive: true });
  const policyPath = join(dir, "policy.yaml");
  if (existsSync(policyPath)) fail(`refusing to overwrite existing ${policyPath}`);

  // NOTE: deliberately NOT readline's `.question()` in a sequential-await
  // style — on Windows, repeated `question()` calls against non-TTY stdin
  // (piped/redirected) reliably stall after the first answer (reproduced
  // standalone, unrelated to this codebase: a Node/libuv quirk, not a bug
  // in this file). Pulling lines from the readline async iterator instead
  // is unaffected and works identically for a live terminal.
  const rl = readline.createInterface({ input: process.stdin });
  const lines = rl[Symbol.asyncIterator]();
  const ask = async (promptText: string): Promise<string> => {
    process.stdout.write(promptText);
    const { value, done } = await lines.next();
    return done ? "" : value.trim();
  };

  let policyText: string;
  try {
    out("AgentLaw policy wizard — pick a starting point:");
    out("  1) Payments & billing (approval threshold + hourly rate escalation)");
    out("  2) Filesystem / coding agent (sandboxed writes, shell forbidden)");
    out("  3) Blank starter (same as `agentlaw init`)");
    const choice = await ask("use case [1-3]: ");

    if (choice === "1") {
      const approveAboveRaw = await ask("auto-approve payments below what amount? [100]: ");
      const hourlyLimitRaw = await ask("max create_payment calls per hour before requiring approval? [5]: ");
      policyText = paymentsPolicy({
        approveAbove: Number(approveAboveRaw || "100"),
        hourlyLimit: Number(hourlyLimitRaw || "5"),
      });
    } else if (choice === "2") {
      const sandboxRootRaw = await ask("sandbox root path? [/home/dev/sandbox/]: ");
      policyText = filesystemPolicy({ sandboxRoot: sandboxRootRaw || "/home/dev/sandbox/" });
    } else {
      policyText = EXAMPLE_POLICY;
    }
  } finally {
    rl.close();
  }

  writeFileSync(policyPath, policyText);
  cmdKeygen(["--out-dir", dir, "--name", "policy"]);

  // Sign immediately with the keypair just generated for this policy — this
  // is a human running the wizard interactively at their own terminal with a
  // brand-new local dev key, squarely "the signer is a human" (see RFC-0001).
  // A general re-sign of an existing/shared key stays the manual `agentlaw
  // sign` step.
  const manifest = readManifestFile(policyPath);
  delete manifest.signature;
  const signed = signManifest(manifest, {
    privateKeyPem: readFileSync(join(dir, "policy.key"), "utf8"),
    keyId: "wizard",
  });
  writeFileSync(policyPath, stringifyYaml(signed));

  for (const warning of lintManifest(signed)) log(`warning: ${warning}`);

  log("");
  log(`policy: ${policyPath} (signed, keyId=wizard)`);
  log(`hash:   ${policyHash(signed)}`);
  log("");
  log("next steps:");
  log(`  wrap your MCP server:`);
  log(`    npx @agentlaw/gateway --policy ${policyPath} --trust ${join(dir, "policy.pub")} -- <your MCP server command>`);
  log("");
  log(`  move ${join(dir, "policy.key")} off this machine (secret manager / CI secret) before using this beyond local dev.`);
  log(
    `  note: this CLI is your operator shell — anything that can already run "agentlaw keygen && agentlaw sign" ` +
      `here could mint its own valid signature too. The real security boundary is tool-call enforcement, not shell access to this command.`,
  );
}

async function cmdRun(argv: string[]): Promise<void> {
  const sep = argv.indexOf("--");
  if (sep === -1 || sep === argv.length - 1) {
    fail("run: expected `-- <downstream MCP server command>` after the flags", 2);
  }
  const { values } = parseArgs({
    args: argv.slice(0, sep),
    options: {
      policy: { type: "string" },
      trust: { type: "string", multiple: true },
      revocations: { type: "string" },
      "allow-unsigned": { type: "boolean", default: false },
      "server-name": { type: "string", default: "server" },
      "audit-dir": { type: "string" },
      session: { type: "string" },
      environment: { type: "string" },
      facts: { type: "string", multiple: true },
    },
  });
  if (!values.policy) fail("run: --policy <file> is required", 2);

  // Host facts (`--facts github-pr`): resolved from the world before each
  // evaluation, never taken from the call. Unknown names fail before stdio opens.
  let facts: GatewayOptions["facts"];
  for (const name of values.facts ?? []) {
    if (name !== "github-pr") fail(`run: --facts ${name}: unknown resolver (known: github-pr)`, 2);
    const token = process.env.AGENTLAW_GITHUB_TOKEN || process.env.GITHUB_TOKEN || process.env.GH_TOKEN || undefined;
    if (!token) {
      log("warning: --facts github-pr without AGENTLAW_GITHUB_TOKEN/GITHUB_TOKEN/GH_TOKEN — $prBase stays absent and rules on it fail closed.");
    }
    const apiBase = process.env.AGENTLAW_GITHUB_API || undefined;
    facts = githubPrFacts({ ...(token !== undefined ? { token } : {}), ...(apiBase !== undefined ? { apiBase } : {}) });
  }

  // Fail-closed: any policy problem exits BEFORE stdio opens — the MCP
  // client sees a failed server and zero tools, never an unguarded one.
  const loaded = loadPolicy({
    ...readRevocations(values.revocations),
    path: values.policy,
    trustedPublicKeysPem: values.trust ? readTrust(values.trust) : [],
    allowUnsigned: values["allow-unsigned"],
  });
  if (loaded.unsigned) log("warning: running with an UNSIGNED policy (--allow-unsigned)");

  // `approvals.mode: external` is the cross-host channel: writes a pending row
  // to Supabase and polls until a human resolves it from the console, instead
  // of the local-TTY `terminal` prompt. Only wired when Supabase is actually
  // configured (AGENTLAW_SUPABASE_URL/KEY, or --environment's matching env) —
  // unconfigured stays fail-closed, same as any other unwired mode.
  let approvalChannel: GatewayOptions["approvalChannel"];
  let remoteAuditSink: GatewayOptions["remoteAuditSink"];
  if (loaded.manifest.approvals?.mode === "external") {
    const environment = values.environment ?? values["server-name"]!;
    const supabaseConfig = { environment };
    const resolvedSupabase = resolveSupabaseConfig(supabaseConfig);
    if (resolvedSupabase) {
      // Audit 2026-10-24 S1: with the service key this process could PATCH its
      // own pending row to approved. AGENTLAW_SINK_SECRET (agentlaw-control
      // db/020) switches the sink to RPCs that can't.
      if (resolvedSupabase.envId && !resolvedSupabase.rpcMode) {
        log(
          "warning: the Supabase sink is using a full-access key — set AGENTLAW_SINK_SECRET " +
            "(least-privilege, agentlaw-control db/020) so this gateway can't approve its own requests.",
        );
      }
      const sink = new SupabaseAgentLawSink(supabaseConfig, loaded.hash);
      remoteAuditSink = sink;
      approvalChannel = new SupabaseApprovalChannel(supabaseConfig);
      await publishEnvironment(supabaseConfig, {
        kind: "mcp",
        policyHash: loaded.hash,
        policy: loaded.manifest,
        mode: "enforce",
        signed: !loaded.unsigned,
        ...(loaded.keyId !== undefined ? { keyId: loaded.keyId } : {}),
      });
    } else {
      log(
        `warning: approvals.mode is "external" but Supabase isn't configured ` +
          `(AGENTLAW_SUPABASE_URL/AGENTLAW_SUPABASE_KEY) — approve verdicts will fail closed.`,
      );
    }
  }

  // Session id comes from the host (flag or env), never from a tool call.
  const session = values.session ?? (process.env.AGENTLAW_SESSION || undefined);

  const [command, ...args] = argv.slice(sep + 1) as [string, ...string[]];
  await runGateway({
    loaded,
    serverName: values["server-name"]!,
    command,
    args,
    ...(values["audit-dir"] !== undefined ? { auditDir: values["audit-dir"] } : {}),
    ...(session !== undefined ? { session } : {}),
    ...(approvalChannel !== undefined ? { approvalChannel } : {}),
    ...(remoteAuditSink !== undefined ? { remoteAuditSink } : {}),
    ...(facts !== undefined ? { facts } : {}),
  });
}

const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);

async function cmdServe(args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      policy: { type: "string" },
      trust: { type: "string", multiple: true },
      revocations: { type: "string" },
      environment: { type: "string" },
      "server-name": { type: "string" },
      "audit-dir": { type: "string" },
      host: { type: "string", default: "127.0.0.1" },
      port: { type: "string", default: "4950" },
      "no-auth": { type: "boolean", default: false },
      "require-expiry": { type: "boolean", default: false },
    },
  });
  if (!values.policy) fail("serve: --policy <file> is required", 2);
  if (!values.environment) fail("serve: --environment <name> is required", 2);
  if (!values.trust?.length) fail("serve: --trust <pub.pem> is required (serve never runs an unsigned policy)", 2);
  const port = Number(values.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) fail(`serve: bad --port "${values.port}"`, 2);
  const token = process.env.AGENTLAW_EVALUATE_TOKEN || undefined;
  // Auth is the default even on loopback: a Caddy/nginx in front of 127.0.0.1
  // makes "loopback" reachable from the internet without the bind changing.
  if (values["no-auth"]) {
    if (!LOOPBACK.has(values.host!)) fail(`serve: --no-auth is only allowed on a loopback --host, not ${values.host}`, 2);
    if (token) fail("serve: --no-auth and AGENTLAW_EVALUATE_TOKEN are contradictory; pick one", 2);
  } else if (!token) {
    fail("serve: set AGENTLAW_EVALUATE_TOKEN (callers present it as a Bearer token), or pass --no-auth on loopback", 2);
  }

  // Fail-closed: a policy that does not verify never opens the port.
  // --require-expiry (E7): sin vencimiento, una versión vieja firmada que
  // permitía más vuelve a cargar si alguien pisa el archivo. Con el flag,
  // una firma "eterna" no abre el puerto.
  const loaded = loadPolicy({
    ...readRevocations(values.revocations),
    path: values.policy,
    trustedPublicKeysPem: readTrust(values.trust),
    ...(values["require-expiry"] ? { requireExpiry: true } : {}),
  });
  for (const warning of lintManifest(loaded.manifest)) log(`warning: ${warning}`);

  const audit = await AuditWriter.open({
    dir: values["audit-dir"] ?? loaded.manifest.audit?.dir ?? "./.agentlaw/audit",
    policyHash: loaded.hash,
  });
  audit.append("policy_loaded", {
    policy: loaded.manifest.metadata.name,
    version: loaded.manifest.metadata.version,
    environment: values.environment,
    via: "http",
    ...(loaded.keyId !== undefined ? { keyId: loaded.keyId } : {}),
  });
  await audit.flush();

  const started = await startEvaluateServer({
    loaded,
    environment: values.environment,
    ...(values["server-name"] !== undefined ? { serverName: values["server-name"] } : {}),
    audit,
    ...(token !== undefined ? { token } : {}),
    host: values.host!,
    port,
  });
  log(`evaluate server for "${values.environment}" on http://${values.host}:${started.port} (policy ${loaded.hash})`);

  const shutdown = async (): Promise<never> => {
    await started.close();
    try {
      await audit.flush();
    } catch (err) {
      log(`audit flush failed: ${(err as Error).message}`);
    }
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  const argv = process.argv.slice(2);
  // `npx @agentlaw/gateway --policy … -- <cmd>` (no subcommand) runs the gateway.
  if (command !== undefined && command.startsWith("-") && argv.includes("--")) {
    try {
      return await cmdRun(argv);
    } catch (err) {
      if (err instanceof PolicyError) fail(`[${err.code}] ${err.message}`);
      throw err;
    }
  }
  try {
    switch (command) {
      case "run":
        return await cmdRun(rest);
      case "serve":
        return await cmdServe(rest);
      case "init":
        return cmdInit(rest);
      case "wizard":
        return await cmdWizard(rest);
      case "validate":
        return cmdValidate(rest);
      case "hash":
        return cmdHash(rest);
      case "keygen":
        return cmdKeygen(rest);
      case "sign":
        return cmdSign(rest);
      case "verify":
        return cmdVerify(rest);
      case "explain":
        return cmdExplain(rest);
      case "audit":
        return await cmdAudit(rest);
      case undefined:
      case "help":
      case "--help":
      case "-h":
        out(USAGE);
        return;
      default:
        fail(`unknown command "${command}"\n\n${USAGE}`, 2);
    }
  } catch (err) {
    if (err instanceof PolicyError) fail(`[${err.code}] ${err.message}`);
    throw err;
  }
}

await main();

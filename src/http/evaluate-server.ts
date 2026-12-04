import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { evaluate, type LoadedPolicy, type Verdict } from "@agentlaw/core";
import { redactArgs } from "@agentlaw/audit";

const DEFAULT_REDACT = ["password", "token", "secret", "apiKey"];
/** A verdict request is a tool name and a handful of facts, never a payload. */
const MAX_BODY_BYTES = 64 * 1024;

/** The slice of AuditWriter this server uses — lets tests inject a failing chain. */
export interface EvaluateAuditChain {
  append(event: string, fields: Record<string, unknown>): unknown;
  flush(): Promise<void>;
}

export interface EvaluateServerOptions {
  /** Signed, verified policy (from `loadPolicy`). An unsigned one is refused. */
  loaded: LoadedPolicy;
  /** The one environment this evaluator answers for; any other is denied. */
  environment: string;
  /** Server identity used in rule matching (`match.server`). Defaults to `environment`. */
  serverName?: string;
  audit: EvaluateAuditChain;
  /** Bearer token callers must present. Absent = no auth (only for a loopback bind). */
  token?: string;
  now?: () => number;
}

export interface EvaluateResponse {
  decision: "allow" | "approve" | "deny";
  effect?: string;
  ruleId?: string;
  reason?: string;
  policyHash?: string;
}

class BadRequest extends Error {}

function send(res: ServerResponse, status: number, body: EvaluateResponse | Record<string, unknown>): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
  res.end(text);
}

function deny(reason: string, extra: Partial<EvaluateResponse> = {}): EvaluateResponse {
  return { decision: "deny", reason, ...extra };
}

/**
 * Sin token (`serve --no-auth`, sólo en loopback) el que puede pegarle al
 * puerto es también una página abierta en el navegador del operador: por DNS
 * rebinding (un dominio suyo que resuelve a 127.0.0.1) o directo a
 * 127.0.0.1 con un POST "simple" (text/plain, sin preflight). El `Host` de la
 * primera no es loopback; la segunda no puede mandar `application/json` sin
 * preflight. Las dos se cortan acá.
 */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

function hostIsLoopback(host: string | undefined): boolean {
  if (!host) return false;
  const h = host.trim().toLowerCase();
  const name = h.startsWith("[") ? h.slice(0, h.indexOf("]") + 1) : h.replace(/:\d+$/, "");
  return LOOPBACK_HOSTS.has(name);
}

function isJsonContentType(value: string | undefined): boolean {
  return (value ?? "").split(";")[0]!.trim().toLowerCase() === "application/json";
}

function tokenMatches(header: string | undefined, token: string): boolean {
  const presented = header?.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
  const a = Buffer.from(presented);
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) throw new BadRequest("body too large");
    chunks.push(chunk as Buffer);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new BadRequest("body is not JSON");
  }
}

function parseCall(body: unknown): { environment: string; tool: string; server?: string; args: Record<string, unknown> } {
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw new BadRequest("body must be an object");
  const b = body as Record<string, unknown>;
  if (typeof b.environment !== "string" || b.environment === "") throw new BadRequest("environment is required");
  if (typeof b.tool !== "string" || b.tool === "") throw new BadRequest("tool is required");
  if (b.server !== undefined && typeof b.server !== "string") throw new BadRequest("server must be a string");
  const args = b.args ?? {};
  if (typeof args !== "object" || args === null || Array.isArray(args)) throw new BadRequest("args must be an object");
  return {
    environment: b.environment,
    tool: b.tool,
    ...(b.server !== undefined ? { server: b.server as string } : {}),
    args: args as Record<string, unknown>,
  };
}

/**
 * The HTTP enforcement point: `POST /evaluate {environment, tool, server?, args}`
 * → `{decision, effect, ruleId, reason?, policyHash}`. For hosts that are not
 * MCP clients (a web app guarding its own write path) but still want the
 * signed policy to decide and the decision to land in the audit chain.
 *
 * Same contract as the stdio gateway, minus the forwarding:
 * - only a SIGNED policy is served — a rule that was proposed but never signed
 *   into the manifest does not exist here;
 * - write-ahead audit: the response leaves only after its chain entry is on
 *   disk; if the chain cannot be written, the answer is deny;
 * - fail-closed: any internal error answers `deny` (HTTP 500), and the caller
 *   treats every non-allow as a no.
 * `server` is pinned: rules match against `serverName`, and a body that names
 * another server is denied (ruleId "server") instead of evaluated — otherwise a
 * caller could dodge a `deny` scoped to one server by sending another name.
 * `approve` is returned as-is: this endpoint has no human channel, and the
 * caller decides what a pending approval means (e.g. treat it as deny).
 */
export function createEvaluateHandler(options: EvaluateServerOptions) {
  const { loaded, environment, audit } = options;
  if (loaded.unsigned) {
    throw new Error("the evaluate server only serves a signed policy (refusing --allow-unsigned)");
  }
  if (options.token !== undefined && options.token.length === 0) {
    // An empty token would match a request with an empty Bearer: refuse it.
    throw new Error("the evaluate server refuses an empty token (omit it to disable auth on loopback)");
  }
  const serverName = options.serverName ?? environment;
  const redactKeys = loaded.manifest.audit?.redactArgs ?? DEFAULT_REDACT;
  const now = options.now ?? Date.now;

  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const path = (req.url ?? "/").split("?")[0];
      if (path === "/health" && req.method === "GET") {
        send(res, 200, { ok: true, environment, policyHash: loaded.hash, ...(loaded.keyId ? { keyId: loaded.keyId } : {}) });
        return;
      }
      if (path !== "/evaluate") {
        send(res, 404, deny("not found"));
        return;
      }
      if (req.method !== "POST") {
        send(res, 405, deny("method not allowed"));
        return;
      }
      if (options.token !== undefined && !tokenMatches(req.headers.authorization, options.token)) {
        send(res, 401, deny("unauthorized"));
        return;
      }
      if (options.token === undefined) {
        if (!hostIsLoopback(req.headers.host)) {
          send(res, 403, deny("forbidden: without a token only a loopback Host is served"));
          return;
        }
        if (!isJsonContentType(req.headers["content-type"])) {
          send(res, 415, deny("unsupported media type: application/json is required"));
          return;
        }
      }

      let call: ReturnType<typeof parseCall>;
      try {
        call = parseCall(await readJson(req));
      } catch (err) {
        if (err instanceof BadRequest) {
          send(res, 400, deny(`bad request: ${err.message}`));
          return;
        }
        throw err;
      }

      const server = call.server ?? serverName;
      const verdict: Verdict =
        call.environment !== environment
          ? {
              decision: "deny",
              effect: "deny",
              ruleId: "environment",
              reason: `this evaluator serves "${environment}", not "${call.environment}"`,
            }
          : server !== serverName
            ? {
                decision: "deny",
                effect: "deny",
                ruleId: "server",
                reason: `this evaluator answers as server "${serverName}", not "${server}"`,
              }
            : evaluate(loaded.compiled, { server, tool: call.tool, args: call.args }, now());

      const { redacted, argsHash } = redactArgs(call.args, redactKeys);
      audit.append("tool_call", {
        via: "http",
        environment: call.environment,
        server,
        tool: call.tool,
        args: redacted,
        argsHash,
        decision: verdict.decision,
        effect: verdict.effect,
        ruleId: verdict.ruleId,
        ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
      });
      await audit.flush(); // write-ahead: no verdict leaves without its record

      send(res, 200, {
        decision: verdict.decision,
        effect: verdict.effect,
        ruleId: verdict.ruleId,
        ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
        policyHash: loaded.hash,
      });
    } catch {
      // Fail-closed: whatever broke (the chain, the evaluator), the answer is no.
      if (!res.headersSent) send(res, 500, deny("internal error"));
      else res.end();
    }
  };
}

export interface StartedEvaluateServer {
  server: Server;
  port: number;
  close(): Promise<void>;
}

export async function startEvaluateServer(
  options: EvaluateServerOptions & { host?: string; port?: number },
): Promise<StartedEvaluateServer> {
  const handle = createEvaluateHandler(options);
  const server = createServer((req, res) => void handle(req, res));
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, options.host ?? "127.0.0.1", () => resolve());
  });
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    server,
    port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

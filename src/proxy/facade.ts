import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListToolsRequestSchema,
  PromptListChangedNotificationSchema,
  ReadResourceRequestSchema,
  ResourceListChangedNotificationSchema,
  ToolListChangedNotificationSchema,
  type ServerCapabilities,
} from "@modelcontextprotocol/sdk/types.js";
import type { FactsResolver } from "./facts.js";
import { evaluate, lintManifest, type LoadedPolicy, type Verdict } from "@agentlaw/core";
import { AuditWriter, redactArgs } from "@agentlaw/audit";
import { scopedEnv } from "./credscope.js";
import { requestApprovalWithTimeout } from "../approvals/broker.js";
import { TerminalApprovalChannel } from "../approvals/terminal-channel.js";
import type { ApprovalChannel } from "../approvals/types.js";

const GATEWAY_VERSION = "0.1.0";
const DEFAULT_REDACT = ["password", "token", "secret", "apiKey"];

export interface GatewayOptions {
  loaded: LoadedPolicy;
  /** Server identity used in rule matching (`match.server`). */
  serverName: string;
  /** Downstream MCP server command. */
  command: string;
  args: string[];
  /** Overrides the manifest's audit.dir. */
  auditDir?: string;
  /**
   * Human-in-the-loop channel for `approve` verdicts, used when the manifest
   * sets `approvals.mode: terminal` or `approvals.mode: external`. Defaults
   * to a real terminal prompt for `terminal`; `external` has no built-in
   * default (the CLI wires @agentlaw/sink-supabase's SupabaseApprovalChannel
   * when Supabase is configured) — an `external` mode with nothing injected
   * here stays fail-closed. Tests inject a scripted fake instead of touching
   * a real TTY or network.
   */
  approvalChannel?: ApprovalChannel;
  /**
   * Id of the agent session this gateway serves. Exposed to rules as the
   * `$session` synthetic arg and stamped by the host, never taken from a tool
   * call. Lets the approval bridge route a human's question back to the
   * session that asked.
   */
  session?: string;
  /**
   * Best-effort mirror of approval events to a remote store (e.g.
   * @agentlaw/sink-supabase's SupabaseAgentLawSink), so a console watching
   * `agentlaw_audit` sees the request/resolution even though the local JSONL
   * file remains the source of truth. Never allowed to affect the verdict:
   * any failure here is swallowed.
   */
  remoteAuditSink?: { append(event: string, fields: Record<string, unknown>): Promise<unknown> };
  /**
   * Resolves host facts (`$prBase`, …) before each evaluation — what is true
   * in the world, not what the agent wrote. A resolver that throws counts as
   * "no facts": rules on them fail closed.
   */
  facts?: FactsResolver;
}

/** Modes with a real channel implementation. Every other/unset value keeps `approve` fail-closed. */
const WIRED_APPROVAL_MODES = new Set(["terminal", "external"]);

async function mirrorAudit(
  sink: GatewayOptions["remoteAuditSink"],
  event: string,
  fields: Record<string, unknown>,
): Promise<void> {
  if (!sink) return;
  try {
    await sink.append(event, fields);
  } catch {
    /* best-effort: the local audit file remains the source of truth */
  }
}

function log(message: string): void {
  process.stderr.write(`[agentlaw] ${message}\n`);
}

function denyPayload(code: string, verdict: Verdict) {
  const reason = verdict.reason ? ` reason=${JSON.stringify(verdict.reason)}` : "";
  return {
    content: [{ type: "text" as const, text: `${code} rule=${verdict.ruleId}${reason}` }],
    isError: true,
  };
}

/**
 * The stdio MCP proxy: an MCP server toward the client, an MCP client toward
 * the downstream it spawns. Every tools/call runs through the deterministic
 * evaluator; the audit entry is flushed to disk BEFORE the call is forwarded
 * (write-ahead audit: no action without its record).
 */
export async function runGateway(options: GatewayOptions): Promise<void> {
  const { loaded, serverName } = options;
  const manifest = loaded.manifest;
  // Session start is stamped by the host here, never taken from a tool call, so
  // `$sessionAgeMs` conditions cannot be spoofed by the agent.
  const sessionStartedAt = Date.now();
  const redactKeys = manifest.audit?.redactArgs ?? DEFAULT_REDACT;
  const auditDir = options.auditDir ?? manifest.audit?.dir ?? "./.agentlaw/audit";
  const approvalChannel =
    options.approvalChannel ?? (manifest.approvals?.mode === "terminal" ? new TerminalApprovalChannel() : undefined);

  for (const warning of lintManifest(manifest)) log(`warning: ${warning}`);
  // `lintManifest` judges the FILE; this judges the HOST. A manifest can declare
  // `external` perfectly and still have been started by a process that wired no
  // channel — the file is right, the deployment is not, and no lint can see it.
  // Said once at startup, because the alternative is discovering it an hour
  // later as a refusal that explains nothing.
  if (manifest.approvals?.mode === "external" && !approvalChannel) {
    log(
      'warning: approvals.mode is "external" but no approval channel was configured — ' +
        "every call needing approval will be denied",
    );
  }

  const audit = await AuditWriter.open({ dir: auditDir, policyHash: loaded.hash });
  audit.append("policy_loaded", {
    policy: manifest.metadata.name,
    version: manifest.metadata.version,
    server: serverName,
    ...(loaded.keyId !== undefined ? { keyId: loaded.keyId } : {}),
    ...(loaded.unsigned ? { unsigned: true } : {}),
  });

  // One shutdown, whoever asks first (signal, client EOF, downstream death).
  // It closes the downstream server BEFORE exiting: `process.exit` does not take
  // the child with it, and an orphaned server holding a pipe nobody reads lives
  // forever — the CI host collected six of them from cancelled jobs (oct-2026).
  let shuttingDown = false;
  let closeDownstream: (() => Promise<void>) | undefined;
  const shutdown = async (code: number): Promise<never> => {
    if (shuttingDown) return new Promise<never>(() => {});
    shuttingDown = true;
    try {
      await closeDownstream?.();
    } catch (err) {
      log(`downstream close failed: ${(err as Error).message}`);
    }
    try {
      await audit.flush();
    } catch (err) {
      log(`audit flush failed: ${(err as Error).message}`);
    }
    process.exit(code);
  };
  process.on("SIGINT", () => void shutdown(0));
  process.on("SIGTERM", () => void shutdown(0));

  // --- downstream ---------------------------------------------------------
  const downstream = new Client({ name: "agentlaw-gateway", version: GATEWAY_VERSION });
  const downstreamTransport = new StdioClientTransport({
    command: options.command,
    args: options.args,
    env: scopedEnv(manifest.credentials?.[serverName]),
    stderr: "inherit",
  });
  await downstream.connect(downstreamTransport);
  const caps = downstream.getServerCapabilities() ?? {};
  log(`downstream "${serverName}" connected (${options.command})`);

  closeDownstream = () => downstreamTransport.close();

  downstream.onclose = () => {
    if (shuttingDown) return;
    audit.append("server_down", { server: serverName });
    log(`downstream "${serverName}" closed — shutting down (fail-closed)`);
    void shutdown(1);
  };

  // --- facade --------------------------------------------------------------
  const facadeCaps: ServerCapabilities = { tools: { listChanged: true } };
  if (caps.resources) facadeCaps.resources = { listChanged: true };
  if (caps.prompts) facadeCaps.prompts = { listChanged: true };

  const facade = new Server(
    { name: "agentlaw", version: GATEWAY_VERSION },
    { capabilities: facadeCaps },
  );

  facade.setRequestHandler(ListToolsRequestSchema, async () => {
    return await downstream.listTools();
  });

  const forwardToDownstream = async (tool: string, args: Record<string, unknown>) => {
    try {
      return await downstream.callTool({ name: tool, arguments: args });
    } catch (err) {
      return {
        content: [{ type: "text" as const, text: `DOWNSTREAM_ERROR ${(err as Error).message}` }],
        isError: true,
      };
    }
  };

  facade.setRequestHandler(CallToolRequestSchema, async (request) => {
    const tool = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;
    let facts: Record<string, unknown> = {};
    if (options.facts) {
      try {
        facts = await options.facts({ server: serverName, tool, args });
      } catch {
        facts = {};
      }
    }
    const verdict = evaluate(loaded.compiled, { server: serverName, tool, args }, Date.now(), {
      sessionStartedAt,
      ...(options.session !== undefined ? { session: options.session } : {}),
      facts,
    });

    const { redacted, argsHash } = redactArgs(args, redactKeys);
    audit.append("tool_call", {
      server: serverName,
      tool,
      args: redacted,
      argsHash,
      decision: verdict.decision,
      effect: verdict.effect,
      ruleId: verdict.ruleId,
      ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
      ...(Object.keys(facts).length > 0 ? { facts } : {}),
      ...(loaded.unsigned ? { unsigned: true } : {}),
    });
    await audit.flush(); // write-ahead: the record exists before the action does

    switch (verdict.decision) {
      case "deny":
        return denyPayload("POLICY_DENIED", verdict);
      case "allow":
        return await forwardToDownstream(tool, args);
      case "approve": {
        const mode = manifest.approvals?.mode;
        if (!WIRED_APPROVAL_MODES.has(mode ?? "") || !approvalChannel) {
          // Every other/unset approvals.mode keeps this fail-closed stub — and
          // so does a wired mode (e.g. "external") with nothing actually
          // injected via GatewayOptions.approvalChannel: the mode alone never
          // opens the door.
          const why =
            mode === undefined
              ? "the manifest declares no approvals.mode"
              : WIRED_APPROVAL_MODES.has(mode)
                ? `approvals.mode is "${mode}" but no approval channel was configured`
                : `approvals.mode "${mode}" has no channel implementation`;
          if (mode && WIRED_APPROVAL_MODES.has(mode) && !approvalChannel) {
            log(`approvals.mode="${mode}" but no approval channel is configured — denying rule=${verdict.ruleId} (fail-closed)`);
          }
          // The attempt and its reason go into the CHAIN, not only onto stderr.
          // Without this the audit of a host that was never wired is
          // indistinguishable from the audit of one where nobody ever tried:
          // both show a tool_call and nothing after it. Whoever has to explain
          // the refusal reads the chain, and stderr is long gone by then.
          const noChannelFields = {
            server: serverName,
            tool,
            ruleId: verdict.ruleId,
            argsHash,
            channel: "none",
          };
          audit.append("approval_requested", noChannelFields);
          audit.append("approval_resolved", {
            server: serverName,
            tool,
            ruleId: verdict.ruleId,
            outcome: "denied",
            reason: why,
          });
          await audit.flush();
          await mirrorAudit(options.remoteAuditSink, "approval_requested", noChannelFields);
          return denyPayload("POLICY_APPROVAL_REQUIRED", verdict);
        }
        const timeoutMs = manifest.approvals!.timeoutMs;
        const requestedFields = {
          server: serverName,
          tool,
          ruleId: verdict.ruleId,
          argsHash,
          timeoutMs,
        };
        audit.append("approval_requested", requestedFields);
        await audit.flush();
        await mirrorAudit(options.remoteAuditSink, "approval_requested", requestedFields);

        const result = await requestApprovalWithTimeout(
          approvalChannel,
          {
            ruleId: verdict.ruleId,
            server: serverName,
            tool,
            // Lo que ve el aprobador y lo que guarda un canal remoto
            // (`agent_approvals`) va redactado igual que el audit: un token en
            // los args no tiene por qué terminar en otra base.
            // El downstream, si se aprueba, recibe los args reales.
            args: redacted as Record<string, unknown>,
            ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
            ...(options.session !== undefined ? { session: options.session } : {}),
          },
          timeoutMs,
        );

        const resolvedFields = {
          server: serverName,
          tool,
          ruleId: verdict.ruleId,
          outcome: result.outcome,
          // Dónde se resolvió (`focus:<host>`), si el canal lo sabe.
          ...(result.via !== undefined ? { via: result.via } : {}),
        };
        audit.append("approval_resolved", resolvedFields);
        await audit.flush();
        await mirrorAudit(options.remoteAuditSink, "approval_resolved", resolvedFields);

        if (result.outcome === "approved") {
          return await forwardToDownstream(tool, args);
        }
        const code = result.outcome === "timeout" ? "POLICY_APPROVAL_TIMEOUT" : "POLICY_APPROVAL_DENIED";
        return denyPayload(code, verdict);
      }
    }
  });

  if (caps.resources) {
    facade.setRequestHandler(ListResourcesRequestSchema, async (request) => {
      return await downstream.listResources(request.params);
    });
    facade.setRequestHandler(ListResourceTemplatesRequestSchema, async (request) => {
      return await downstream.listResourceTemplates(request.params);
    });
    facade.setRequestHandler(ReadResourceRequestSchema, async (request) => {
      audit.append("resource_read", { server: serverName, uri: request.params.uri });
      return await downstream.readResource(request.params);
    });
    downstream.setNotificationHandler(ResourceListChangedNotificationSchema, async () => {
      await facade.notification({ method: "notifications/resources/list_changed" });
    });
  }

  if (caps.prompts) {
    facade.setRequestHandler(ListPromptsRequestSchema, async (request) => {
      return await downstream.listPrompts(request.params);
    });
    facade.setRequestHandler(GetPromptRequestSchema, async (request) => {
      return await downstream.getPrompt(request.params);
    });
    downstream.setNotificationHandler(PromptListChangedNotificationSchema, async () => {
      await facade.notification({ method: "notifications/prompts/list_changed" });
    });
  }

  downstream.setNotificationHandler(ToolListChangedNotificationSchema, async () => {
    await facade.notification({ method: "notifications/tools/list_changed" });
  });

  const facadeTransport = new StdioServerTransport();
  facadeTransport.onclose = () => {
    log("client disconnected — shutting down");
    void shutdown(0);
  };
  await facade.connect(facadeTransport);
  // The SDK's StdioServerTransport never reacts to EOF on stdin, so a client
  // that dies without a close handshake (SIGKILL, a cancelled CI job) left the
  // gateway running with nobody on the other end. EOF IS the disconnect.
  process.stdin.once("end", () => {
    log("client stdin closed — shutting down");
    void shutdown(0);
  });
  log(`serving policy ${manifest.metadata.name}@${manifest.metadata.version} (${loaded.hash})`);
}

// Runs the REAL, built runGateway() (dist/index.js — same artifact the CLI
// uses) in its own subprocess, with a scripted ApprovalChannel injected via
// GatewayOptions instead of the real TerminalApprovalChannel. This exercises
// the actual approve-branch wiring in proxy/facade.ts (audit events, timeout
// race, forwarding on approval) without touching a real TTY.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadPolicy } from "@agentlaw/core";
import { runGateway } from "../../dist/index.js";

const { POLICY, TRUST, AUDIT_DIR, SERVER_NAME, APPROVAL_ANSWER, APPROVAL_RECORD } = process.env;

const loaded = loadPolicy({
  path: POLICY,
  trustedPublicKeysPem: [readFileSync(TRUST, "utf8")],
});

// approve: resolves true. deny: resolves false. timeout: never resolves —
// lets the broker's own timeoutMs win the race, exercising onTimeout:"deny".
const fakeChannel = {
  async requestApproval(request) {
    // Deja a la vista lo que el canal recibió (lo que un canal
    // remoto guardaría en agent_approvals).
    if (APPROVAL_RECORD) writeFileSync(APPROVAL_RECORD, JSON.stringify(request));
    if (APPROVAL_ANSWER === "approve") return true;
    if (APPROVAL_ANSWER === "deny") return false;
    if (APPROVAL_ANSWER === "throw") throw new Error("scripted channel failure");
    return new Promise(() => {}); // "timeout"
  },
};

await runGateway({
  loaded,
  serverName: SERVER_NAME,
  command: process.execPath,
  args: [fileURLToPath(new URL("./mock-server.mjs", import.meta.url))],
  auditDir: AUDIT_DIR,
  approvalChannel: fakeChannel,
});

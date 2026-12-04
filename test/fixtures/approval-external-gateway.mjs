// Runs the REAL, built runGateway() with approvals.mode:"external" — the
// cross-host channel. Exercises the same approve-branch wiring as
// approval-gateway.mjs, but proves two extra things that only apply to
// "external": (1) a fake ApprovalChannel injected via GatewayOptions is
// actually used (mirroring how the CLI wires SupabaseApprovalChannel), and
// (2) approval_requested/approval_resolved get mirrored to a remote sink.
// NO_CHANNEL=1 omits the channel entirely, to prove "external" without an
// injected channel stays fail-closed just like an unwired mode.
import { readFileSync, appendFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadPolicy } from "@agentlaw/core";
import { runGateway } from "../../dist/index.js";

const { POLICY, TRUST, AUDIT_DIR, SERVER_NAME, APPROVAL_ANSWER, REMOTE_LOG, NO_CHANNEL, SESSION, REQUEST_LOG } = process.env;

const loaded = loadPolicy({
  path: POLICY,
  trustedPublicKeysPem: [readFileSync(TRUST, "utf8")],
});

const fakeChannel = {
  async requestApproval(request) {
    // Record what the channel was handed, so the test can see the session.
    if (REQUEST_LOG) appendFileSync(REQUEST_LOG, JSON.stringify(request) + "\n");
    // "approve-focus" answers like an approval UI card would; "truthy-string" is a
    // buggy channel that must NOT open.
    if (APPROVAL_ANSWER === "approve-focus") return { approved: true, via: "ui:host-1" };
    if (APPROVAL_ANSWER === "truthy-string") return "yes";
    return APPROVAL_ANSWER === "approve";
  },
};

const remoteAuditSink = REMOTE_LOG
  ? {
      async append(event, fields) {
        appendFileSync(REMOTE_LOG, JSON.stringify({ event, ...fields }) + "\n");
        return null;
      },
    }
  : undefined;

await runGateway({
  loaded,
  serverName: SERVER_NAME,
  command: process.execPath,
  args: [fileURLToPath(new URL("./mock-server.mjs", import.meta.url))],
  auditDir: AUDIT_DIR,
  ...(NO_CHANNEL === "1" ? {} : { approvalChannel: fakeChannel }),
  ...(remoteAuditSink ? { remoteAuditSink } : {}),
  ...(SESSION ? { session: SESSION } : {}),
});

import tty from "node:tty";
import fs from "node:fs";
import { createInterface } from "node:readline/promises";
import type { ApprovalChannel, ApprovalRequest } from "./types.js";

function ttyPaths(): { inPath: string; outPath: string } {
  return process.platform === "win32"
    ? { inPath: "\\\\.\\CONIN$", outPath: "\\\\.\\CONOUT$" }
    : { inPath: "/dev/tty", outPath: "/dev/tty" };
}

/**
 * Control characters (C0, DEL, C1 — `\u009b` is an 8-bit CSI) and the bidi
 * overrides/isolates, shown as `\uXXXX` instead of reaching the terminal.
 * The tool name is chosen by the agent, not by the downstream server: without
 * this, `tool: "Read\n  args: {}\n  approve this call? [y/N] \u001b[8m"` paints
 * a fake prompt and hides the real one, and a U+202E in the args reorders what
 * the human reads. `JSON.stringify` alone escapes C0 but not C1 nor bidi.
 */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

function visible(text: string): string {
  return text.replace(UNSAFE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** The exact text the human is asked to approve — exported for tests. */
export function approvalQuestion(request: ApprovalRequest): string {
  const reason = request.reason ? ` (${visible(request.reason)})` : "";
  return (
    `\n[agentlaw] APPROVAL REQUIRED — rule=${visible(request.ruleId)} server=${visible(request.server)} ` +
    `tool=${visible(request.tool)}${reason}\n` +
    `  args: ${visible(JSON.stringify(request.args))}\n` +
    `  approve this call? [y/N] `
  );
}

/**
 * Prompts a human on the enforcement host's controlling terminal.
 *
 * The gateway process's own stdin/stdout are already the MCP JSON-RPC pipe
 * to the connected client (see proxy/facade.ts's StdioServerTransport) — a
 * prompt cannot use process.stdin/stdout without corrupting that protocol
 * stream. This channel opens the console device directly instead: `/dev/tty`
 * on POSIX, `CONIN$`/`CONOUT$` on Windows.
 *
 * No controlling terminal (e.g. a GUI-hosted agent host with no console at
 * all) => the open fails and this channel denies, loudly, on stderr. It
 * never silently allows.
 */
export class TerminalApprovalChannel implements ApprovalChannel {
  async requestApproval(request: ApprovalRequest): Promise<boolean> {
    const { inPath, outPath } = ttyPaths();
    let inFd: number;
    let outFd: number;
    try {
      inFd = fs.openSync(inPath, "r");
      outFd = fs.openSync(outPath, "w");
    } catch (err) {
      process.stderr.write(
        `[agentlaw] no controlling terminal available for approval prompt ` +
          `(${(err as Error).message}) — denying rule=${request.ruleId}\n`,
      );
      return false;
    }

    const input = new tty.ReadStream(inFd);
    const output = new tty.WriteStream(outFd);
    const rl = createInterface({ input, output });
    try {
      const answer = await rl.question(approvalQuestion(request));
      return /^y(es)?$/i.test(answer.trim());
    } finally {
      rl.close();
      input.destroy();
      output.destroy();
    }
  }
}

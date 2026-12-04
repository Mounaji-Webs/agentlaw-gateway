import type { ApprovalChannel, ApprovalRequest } from "./types.js";

export type ApprovalOutcome = "approved" | "denied" | "timeout";

export interface ApprovalResult {
  outcome: ApprovalOutcome;
  /** Where the human resolved it, when the channel says so (never on timeout). */
  via?: string;
}

/**
 * Races a channel's answer against `timeoutMs` (manifest.approvals.timeoutMs,
 * onTimeout is always "deny" per the schema). Any thrown or rejected channel
 * error is also treated as denied — the channel can only ever open the
 * door, it can never fail open.
 */
export async function requestApprovalWithTimeout(
  channel: ApprovalChannel,
  request: ApprovalRequest,
  timeoutMs: number,
): Promise<ApprovalResult> {
  let timer: NodeJS.Timeout;
  // The channel learns OUR deadline, not a clock of its own that starts later:
  // otherwise a vote can land after we timed out and still read as approved.
  const deadlineAt = Date.now() + timeoutMs;
  const timeout = new Promise<ApprovalResult>((resolveTimeout) => {
    timer = setTimeout(() => resolveTimeout({ outcome: "timeout" }), timeoutMs);
  });
  const answer = (async (): Promise<ApprovalResult> => {
    try {
      const answer = await channel.requestApproval({ ...request, deadlineAt });
      // Fail-closed normalization: only a literal `true` (or `{approved: true}`)
      // opens. A truthy string or a malformed object is a denial.
      const approved = answer === true || (typeof answer === "object" && answer !== null && answer.approved === true);
      const via = typeof answer === "object" && answer !== null && typeof answer.via === "string" && answer.via.trim() !== ""
        ? answer.via.trim().slice(0, 120)
        : undefined;
      return via ? { outcome: approved ? "approved" : "denied", via } : { outcome: approved ? "approved" : "denied" };
    } catch {
      return { outcome: "denied" };
    }
  })();
  try {
    return await Promise.race([answer, timeout]);
  } finally {
    clearTimeout(timer!);
  }
}

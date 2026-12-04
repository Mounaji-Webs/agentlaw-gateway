export interface ApprovalRequest {
  ruleId: string;
  server: string;
  tool: string;
  args: Record<string, unknown>;
  reason?: string;
  /**
   * Id of the agent session that made the call, stamped
   * by the host (`--session` / `AGENTLAW_SESSION`), never taken from the tool
   * call's args. A channel that reaches a human (e.g. an approval UI) uses it to route
   * the human's questions back to that session. Absent when the host gave none.
   */
  session?: string;
  /**
   * When the gateway stops waiting (epoch ms, `Date.now()` clock), stamped by
   * the broker from manifest.approvals.timeoutMs right before it asks. A
   * channel that leaves the answer somewhere a human can still vote (a
   * Supabase row, an approval UI card) must make that vote expire at this instant:
   * a "yes" that lands after the gateway already timed out is not a yes.
   * Absent when the caller didn't go through the broker.
   */
  deadlineAt?: number;
}

/**
 * A pluggable human-in-the-loop channel. `requestApproval` must resolve
 * `true`/`false` — it must never leave the caller hanging. Any thrown or
 * rejected call is treated as denied by the broker (defense in depth): a
 * buggy channel can never fail open.
 */
export interface ApprovalChannel {
  requestApproval(request: ApprovalRequest): Promise<boolean | ApprovalAnswer>;
}

/**
 * The richer answer a channel MAY give: who-knows-where the human said it.
 * `via` lands in the `approval_resolved` audit entry (e.g. `ui:host-1` when
 * the approval was resolved from an approval UI card). Only
 * `approved === true` opens — anything else is a denial.
 */
export interface ApprovalAnswer {
  approved: boolean;
  via?: string;
}

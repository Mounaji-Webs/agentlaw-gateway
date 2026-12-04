import assert from "node:assert/strict";
import { test } from "node:test";
import { requestApprovalWithTimeout } from "../src/approvals/broker.js";
import type { ApprovalRequest } from "../src/approvals/types.js";

// Prueba de fuego 2026-11-11, caso D: the external channel ran a clock of its
// own and accepted a vote after the broker had already timed out. The broker
// now tells the channel its deadline.
test("the broker hands the channel its own deadline (deadlineAt = start + timeoutMs)", async () => {
  let seen: ApprovalRequest | undefined;
  const antes = Date.now();
  const result = await requestApprovalWithTimeout(
    { requestApproval: async (r) => { seen = r; return true; } },
    { ruleId: "r", server: "s", tool: "t", args: {} },
    5_000,
  );
  const despues = Date.now();
  assert.equal(result.outcome, "approved");
  assert.ok(typeof seen?.deadlineAt === "number", "the channel never learned when the gateway gives up");
  assert.ok(seen!.deadlineAt! >= antes + 5_000 && seen!.deadlineAt! <= despues + 5_000);
});

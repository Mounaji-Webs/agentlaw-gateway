import { getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { CredentialScope } from "@agentlaw/core";

/**
 * Environment for a spawned downstream server, per the policy's
 * `credentials` block. Absent block = "none": the child gets only the SDK's
 * minimal safe environment — a credential the policy never named cannot
 * leak into a tool process.
 */
export function scopedEnv(scope: CredentialScope | undefined): Record<string, string> {
  const base = getDefaultEnvironment();
  if (!scope || scope.env === "none") return base;
  if (scope.env === "inherit") {
    return Object.fromEntries(
      Object.entries(process.env).filter(([, v]) => v !== undefined),
    ) as Record<string, string>;
  }
  const out = { ...base };
  for (const name of scope.allow ?? []) {
    const value = process.env[name];
    if (value !== undefined) out[name] = value;
  }
  return out;
}

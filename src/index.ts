/**
 * @agentlaw/gateway — programmatic surface.
 * Multi-server config is planned; the CLI is available via the
 * `agentlaw` bin.
 */
export { scopedEnv } from "./proxy/credscope.js";
export { runGateway, type GatewayOptions } from "./proxy/facade.js";
export { githubPrFacts, type FactsResolver, type FactsInput, type GithubPrFactsOptions } from "./proxy/facts.js";
export type { ApprovalChannel, ApprovalRequest } from "./approvals/types.js";
export { TerminalApprovalChannel } from "./approvals/terminal-channel.js";
export { requestApprovalWithTimeout, type ApprovalOutcome, type ApprovalResult } from "./approvals/broker.js";
export {
  createEvaluateHandler,
  startEvaluateServer,
  type EvaluateServerOptions,
  type EvaluateAuditChain,
  type EvaluateResponse,
  type StartedEvaluateServer,
} from "./http/evaluate-server.js";

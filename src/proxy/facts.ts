/**
 * Host facts: values the enforcement point resolves ITSELF before evaluating,
 * so a rule can decide on what is true in the world instead of on what the
 * agent wrote in the call. They reach the policy as `$`-prefixed condition
 * args (core `EvalContext.facts`) and shadow anything the model sent.
 */
export interface FactsInput {
  server: string;
  tool: string;
  args: Record<string, unknown>;
}

/** Returns `$`-prefixed facts. Must not throw for "unknown"; omit the fact instead. */
export type FactsResolver = (call: FactsInput) => Promise<Record<string, unknown>>;

export interface GithubPrFactsOptions {
  /** GitHub token with read access to the repos' pull requests. Absent → no facts. */
  token?: string;
  /** Tools whose `{repo, number}` names a PR. Default: mcp-github-ops' merge_pr / flow_ship. */
  tools?: string[];
  apiBase?: string;
  /** Injected in tests. */
  fetch?: typeof fetch;
  timeoutMs?: number;
}

const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

/**
 * `merge_pr` / `flow_ship` of mcp-github-ops take `{repo, number}` and merge
 * into whatever base the PR has on GitHub — there is no `base` argument. A
 * policy that decides on `arg: base` therefore judges a value the tool ignores
 * and the agent controls. This resolver reads
 * the PR and hands the policy:
 *
 * - `$prBase`: the PR's real base branch;
 * - `$baseMismatch`: true when the call ALSO carries a `base` that differs —
 *   an agent claiming another target than the one GitHub will merge into.
 *
 * Fail-closed by absence: any failure (no token, bad args, network, non-200)
 * yields no facts, so rules on `$prBase` do not hold and fall to their `else`.
 */
export function githubPrFacts(options: GithubPrFactsOptions = {}): FactsResolver {
  const tools = new Set(options.tools ?? ["merge_pr", "flow_ship"]);
  const apiBase = (options.apiBase ?? "https://api.github.com").replace(/\/+$/, "");
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;

  return async ({ tool, args }) => {
    if (!tools.has(tool) || !options.token) return {};
    const { repo, number } = args;
    if (typeof repo !== "string" || !REPO_RE.test(repo)) return {};
    if (typeof number !== "number" || !Number.isInteger(number) || number <= 0) return {};
    try {
      const res = await doFetch(`${apiBase}/repos/${repo}/pulls/${number}`, {
        headers: {
          accept: "application/vnd.github+json",
          authorization: `Bearer ${options.token}`,
          "x-github-api-version": "2022-11-28",
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) return {};
      const body = (await res.json()) as { base?: { ref?: unknown } };
      const prBase = body?.base?.ref;
      if (typeof prBase !== "string" || prBase === "") return {};
      return {
        $prBase: prBase,
        $baseMismatch: args.base !== undefined && args.base !== prBase,
      };
    } catch {
      return {};
    }
  };
}

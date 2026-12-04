# @agentlaw/gateway

The `agentlaw` CLI and MCP policy gateway — the enforcement point of [AgentLaw](https://agentlaw.dev). Wraps any MCP server behind a signed policy manifest: every tool call is checked by the deterministic engine in `@agentlaw/core` and allowed, paused for human approval, or denied — fail-closed, hash-chain audited.

## Quickstart

```sh
npx @agentlaw/gateway wizard .
```

Scaffolds a signed, ready-to-run `policy.yaml` (template + thresholds + keypair) and prints the `.mcp.json` snippet to wrap your MCP servers:

```jsonc
{
  "mcpServers": {
    "safe-fs": {
      "command": "npx",
      "args": ["-y", "@agentlaw/gateway", "--policy", "policy.yaml", "--trust", "policy.pub",
               "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/sandbox"]
    }
  }
}
```

## CLI

| Command | What it does |
| --- | --- |
| `agentlaw wizard .` | Guided setup: template, thresholds, signed policy + keypair. |
| `agentlaw sign` | Sign a manifest with your Ed25519 private key. |
| `agentlaw verify` | Verify a manifest's signature against a trusted public key. |
| `agentlaw explain` | Dry-run: the verdict a tool call would receive, naming the rule. |
| `agentlaw audit verify` | Check the integrity of the hash-chained audit log. |
| `agentlaw serve` | HTTP evaluator for hosts that are not MCP clients (see below). |

### `agentlaw serve` — the HTTP evaluator

For an app that guards its own write path instead of proxying an MCP server:

```sh
AGENTLAW_EVALUATE_TOKEN=… agentlaw serve --policy policy.yaml --trust policy.pub \
  --environment my-app --port 4950 --audit-dir ./audit
```

`POST /evaluate {environment, tool, server?, args}` → `{decision, effect, ruleId, reason?, policyHash}`
(`Authorization: Bearer <token>`). Same guarantees as the gateway: only a **signed** policy is
served (no `--allow-unsigned`; a rule that was proposed but never signed into the manifest does
not exist here), every verdict is written to the audit chain **before** it is answered, and any
internal error answers HTTP 500 with `decision: "deny"`. `approve` is returned as-is — there is no
human channel on this path, so the caller decides (treat it as no). Binds to `127.0.0.1` by
default and requires `AGENTLAW_EVALUATE_TOKEN` even there (a reverse proxy in front of loopback
makes it public); `--no-auth` opts out, and only on a loopback `--host`. `server` is pinned to
`--server-name`: a body naming another server is denied, not evaluated. A signature that expires
while `serve` is up turns every answer into `deny`. `GET /health` reports the policy hash.

Human-in-the-loop `approve` rules prompt on the enforcement host's own terminal — no external service; no terminal means deny, never silent allow.

Spec and threat model: [RFC-0001](https://github.com/Mounaji-Webs/agentlaw-gateway/blob/main/spec/rfc-0001-policy-manifest.md).

## Development

```sh
npm install
npm run build
npm test
```

Node 22 or newer. The policy engine lives in [`@agentlaw/core`](https://www.npmjs.com/package/@agentlaw/core) and the hash-chained audit log in [`@agentlaw/audit`](https://www.npmjs.com/package/@agentlaw/audit); this repo is the gateway and CLI only.

## License

Apache-2.0 — see [LICENSE](LICENSE).

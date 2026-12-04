// mcp-github-ops de mentira: merge_pr con su firma real ({repo, number, …}, sin `base`).
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "mock-github-ops", version: "0.0.1" });
server.registerTool(
  "merge_pr",
  {
    description: "merge a PR",
    inputSchema: { repo: z.string(), number: z.number().int(), confirm: z.boolean().default(false) },
  },
  async ({ repo, number }) => ({ content: [{ type: "text", text: `merged ${repo}#${number}` }] }),
);
await server.connect(new StdioServerTransport());

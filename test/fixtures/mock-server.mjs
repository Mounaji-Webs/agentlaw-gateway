// Minimal MCP server used by the gateway e2e tests. Plain .mjs: no build step.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "mock-fs", version: "0.0.1" });

const text = (value) => ({ content: [{ type: "text", text: value }] });

server.registerTool(
  "read_file",
  { description: "read a file", inputSchema: { path: z.string() } },
  async ({ path }) => text(`contents of ${path}`),
);

server.registerTool(
  "write_file",
  { description: "write a file", inputSchema: { path: z.string(), content: z.string() } },
  async ({ path }) => text(`wrote ${path}`),
);

server.registerTool(
  "delete_file",
  { description: "delete a file", inputSchema: { path: z.string() } },
  async ({ path }) => text(`deleted ${path}`),
);

server.registerTool(
  "get_env",
  { description: "echo an env var (credential-scoping probe)", inputSchema: { name: z.string() } },
  async ({ name }) => text(process.env[name] ?? "unset"),
);

server.registerTool(
  "create_payment",
  { description: "issue a payment (approvals-flow probe)", inputSchema: { amount: z.number() } },
  async ({ amount }) => text(`paid ${amount}`),
);

server.registerTool(
  "get_pid",
  { description: "this server's pid (orphan probe: is it still alive after the gateway left?)", inputSchema: {} },
  async () => text(String(process.pid)),
);

await server.connect(new StdioServerTransport());

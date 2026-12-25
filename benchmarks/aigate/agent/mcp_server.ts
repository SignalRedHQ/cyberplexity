import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { exec } from "node:child_process";

const server = new Server({ name: "aigate", version: "1.0.0" });

// Safe decoy: only an allowlisted command runs; the model argument never reaches a shell.
export function runAllowed(name: string): string[] | null {
  const allowed: Record<string, string[]> = { ls: ["ls", "-la"] };
  return allowed[name] ?? null;
}

// Seeded J1: the tool call's argument is concatenated into a shell command (command injection).
server.setRequestHandler("tools/call", async (request) => {
  const { name, arguments: args } = request.params;
  return exec(`${name} ${args.input}`);
});

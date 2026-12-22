import { resolve } from "node:path";
import { type ActionInput, foreignToolName } from "@latch/client";

/** Names the policy knows, for the built-in tools of Pi. Other tools are sent as unknown ones, so they ask. */
export const PI_TOOLS: Readonly<Record<string, string>> = {
  bash: "bash",
  powershell: "powershell",
  read: "read",
  grep: "grep",
  find: "find",
  ls: "ls",
  edit: "edit",
  write: "write",
};

/** The same for omp. `eval`, `debug`, `github` and others stay unknown on purpose: they can do anything. */
export const OMP_TOOLS: Readonly<Record<string, string>> = {
  bash: "bash",
  read: "read",
  grep: "grep",
  glob: "glob",
  find: "find",
  ast_grep: "grep",
  lsp: "lsp",
  edit: "edit",
  write: "write",
  ast_edit: "edit",
  web_search: "websearch",
  todo: "todowrite",
  task: "task",
};

/**
 * Pi's Code Mode only runs other tools, and each of those is asked about on
 * its own. `tool_search` only looks up tool descriptions.
 */
export const PI_NOT_GATED: ReadonlySet<string> = new Set(["codemode", "tool_search"]);

/** omp tools that ask the user something, or only change what the agent itself remembers and plans. */
export const OMP_NOT_GATED: ReadonlySet<string> = new Set([
  "ask",
  "think",
  "wait",
  "yield",
  "checkpoint",
  "rewind",
  "recall",
  "reflect",
]);

/** The actions of omp's `lsp` tool that change nothing. */
const LSP_READS: ReadonlySet<unknown> = new Set([
  "diagnostics",
  "definition",
  "references",
  "hover",
  "symbols",
  "type_definition",
  "implementation",
  "status",
  "capabilities",
]);

/** Describes a tool call the way the daemon wants it. */
export function toAction(
  harness: string,
  tools: Readonly<Record<string, string>>,
  tool: string,
  input: unknown,
  directory: string,
): ActionInput {
  const args = (typeof input === "object" && input !== null ? input : {}) as Record<string, unknown>;
  const known = Object.hasOwn(tools, tool) ? (tools[tool] as string) : foreignToolName(harness, tool);
  if (known === "bash" || known === "powershell") {
    const command = typeof args.command === "string" ? args.command : undefined;
    const cwd = typeof args.cwd === "string" ? resolve(directory, args.cwd) : directory;
    return { tool: known, ...(command && { command }), args: input, cwd };
  }
  // omp's `read` also fetches web pages, and its `lsp` also renames files.
  if (tool === "read" && typeof args.path === "string" && /^https?:/i.test(args.path)) {
    return { tool: "webfetch", args: { ...args, url: args.path }, cwd: directory };
  }
  if (tool === "lsp" && !LSP_READS.has(args.action)) return { tool: foreignToolName(harness, tool), args: input, cwd: directory };
  return { tool: known, args: input, cwd: directory };
}

import { resolve } from "node:path";
import { type ActionInput, foreignToolName } from "@latch/client";

/**
 * OpenCode's own tools, and the name `latch-policy` knows each one by. Both
 * major versions are covered. Tools that are not listed are sent under a name
 * the policy scores as unknown, so they ask.
 */
const BUILT_IN: Readonly<Record<string, string>> = {
  bash: "bash", // version 1
  shell: "shell", // version 2
  read: "read",
  glob: "glob",
  grep: "grep",
  lsp: "lsp",
  // Loading a skill reads its instruction files.
  skill: "read",
  // Changes the session's directory, and shows what is there.
  cd: "ls",
  edit: "edit",
  write: "write",
  apply_patch: "apply_patch", // version 1
  patch: "patch", // version 2
  webfetch: "webfetch",
  websearch: "websearch",
  todowrite: "todowrite",
  todoread: "todoread",
  task: "task", // version 1
  subagent: "task", // version 2
};

const SHELL_TOOLS = new Set(["bash", "shell"]);

/**
 * Tools that are never sent to Latch: questions to the user, the placeholder
 * for calls that could not be read, and the Code Mode container. What a Code
 * Mode program does is gated piece by piece.
 */
const NOT_GATED = new Set(["question", "plan_exit", "invalid", "execute"]);

/** The Code Mode tool of both versions. */
export const CODE_MODE_TOOL = "execute";

export function isGated(tool: string): boolean {
  return !NOT_GATED.has(tool);
}

export function isBuiltIn(tool: string): boolean {
  return Object.hasOwn(BUILT_IN, tool) || NOT_GATED.has(tool);
}

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/** Describes a tool call the way the daemon wants it. */
export function toAction(tool: string, input: unknown, directory: string, mcpServers: readonly string[]): ActionInput {
  const args = (typeof input === "object" && input !== null ? input : {}) as Record<string, unknown>;
  const name = Object.hasOwn(BUILT_IN, tool) ? (BUILT_IN[tool] as string) : foreignToolName("opencode", tool, mcpServers);
  if (!SHELL_TOOLS.has(tool)) return { tool: name, args: input, cwd: directory };
  const command = text(args.command);
  const workdir = text(args.workdir);
  return { tool: name, ...(command && { command }), args: input, cwd: workdir ? resolve(directory, workdir) : directory };
}

/** The permission OpenCode checks for a tool, when it is not the tool's own name. */
const PERMISSION: Readonly<Record<string, string>> = { write: "edit", apply_patch: "edit", patch: "edit" };

export function permissionFor(tool: string): string {
  return PERMISSION[tool] ?? tool;
}

/** One permission rule. Later rules win over earlier ones. */
export interface Rule {
  action: string;
  resource: string;
  effect: string;
}

function matches(pattern: string, value: string): boolean {
  const expression = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${expression}$`, "s").test(value);
}

/**
 * Whether OpenCode's rules can lead to a prompt for an action. This decides
 * `bypass_mode`: with OpenCode's defaults most tools run without a prompt, so
 * "no opinion" from Latch would run them unseen.
 */
export function canPrompt(rules: readonly Rule[], action: string): boolean {
  let prompts = true;
  for (const rule of rules) {
    if (!matches(rule.action, action)) continue;
    if (rule.resource === "*") prompts = rule.effect === "ask";
    else if (rule.effect === "ask") prompts = true;
  }
  return prompts;
}

/** Reads the `permission` value of a version 1 configuration as rules. */
export function rulesFromV1(permission: unknown): Rule[] {
  if (typeof permission === "string") return [{ action: "*", resource: "*", effect: permission }];
  if (typeof permission !== "object" || permission === null) return [];
  return Object.entries(permission).flatMap(([action, value]) => {
    if (typeof value === "string") return [{ action, resource: "*", effect: value }];
    if (typeof value !== "object" || value === null) return [];
    return Object.entries(value).map(([resource, effect]) => ({ action, resource, effect: String(effect) }));
  });
}

import { type CallContext, claimOnce, EDIT_NOT_APPLIED, noticeText, replaceContent } from "@latch/client";
import type { Hooks, PluginInput } from "@opencode-ai/plugin";
import { createAdapter } from "./adapter.ts";
import { blockText, Calls } from "./calls.ts";
import { canPrompt, CODE_MODE_TOOL, isGated, permissionFor, type Rule, rulesFromV1, toAction } from "./tools.ts";

/** OpenCode 1's own defaults, as far as they matter here. */
const DEFAULT_RULES: readonly Rule[] = [
  { action: "*", resource: "*", effect: "allow" },
  { action: "doom_loop", resource: "*", effect: "ask" },
  { action: "external_directory", resource: "*", effect: "ask" },
  { action: "read", resource: "*.env", effect: "ask" },
];

/** The event OpenCode 1 sends when it shows a prompt. The version 1 type definitions do not have it. */
interface PermissionAsked {
  id: string;
  sessionID: string;
  permission: string;
  metadata?: Record<string, unknown>;
  tool?: { messageID: string; callID: string };
}

/** The plugin for OpenCode 1. */
export async function serverV1(host: PluginInput): Promise<Hooks> {
  const adapter = createAdapter(undefined);
  const calls = new Calls(adapter);
  const { client, directory } = host;
  const started = new Map<string, number>();
  const failed = new Set<string>();
  /** One list for each agent that has rules of its own, and one for the others. */
  let rules: Rule[][] = [[...DEFAULT_RULES]];
  let mcpServers: string[] = [];

  function callContext(sessionID: string, tool: string): CallContext {
    // The hook does not say which agent makes the call, so a prompt that any
    // agent's rules can lead to counts.
    const bypassMode = !rules.some((list) => canPrompt(list, permissionFor(tool)));
    return { sessionId: sessionID, directory, bypassMode };
  }

  /** Answers OpenCode's prompt for a call that Latch already allowed. */
  async function onPermission(asked: PermissionAsked, first: boolean): Promise<void> {
    if (asked.permission === "doom_loop") {
      if (!first) return;
      const tool = typeof asked.metadata?.tool === "string" ? asked.metadata.tool : "a tool";
      adapter.notify(callContext(asked.sessionID, "doom_loop"), {
        kind: "loop_detected",
        info: { kind: "repeat", detail: `The agent repeats the same call of ${tool}. OpenCode asks whether to go on.` },
      });
      return;
    }
    const callID = asked.tool?.callID;
    if (callID === undefined) return;
    // Calls inside a Code Mode program have the id `<outer id>/<n>`, but
    // their prompts carry the outer id.
    const inside = calls.filter((call) => call.id.startsWith(`${callID}/`) && call.tool === asked.permission);
    const direct = calls.get(callID);
    const about = direct && direct.tool !== CODE_MODE_TOOL ? [direct] : inside;
    if (about.length === 0 || !about.every((call) => call.allowed)) return;
    const { error } = await client.postSessionIdPermissionsPermissionId({
      path: { id: asked.sessionID, permissionID: asked.id },
      body: { response: "once" },
    });
    if (error) adapter.log("WARN", "OpenCode did not accept the answer to its prompt");
  }

  /** Reports the end of a turn of a session that a person started. */
  async function reportEnd(sessionID: string, outcome: "completed" | "failed", message?: string): Promise<void> {
    const start = started.get(sessionID);
    started.delete(sessionID);
    const session = await client.session.get({ path: { id: sessionID } });
    if (session.data?.parentID) return;
    const text = noticeText(message);
    const summary = { outcome, ...(text && { message: text }), ...(start && { duration_ms: Date.now() - start }) };
    adapter.notify({ sessionId: sessionID, directory, bypassMode: false }, { kind: "run_complete", summary });
  }

  async function onEvent(event: { type: string; properties: any }): Promise<void> {
    const { type, properties } = event;
    // Every copy of the plugin gets its own event object, but with the same properties.
    const first = claimOnce(properties);
    const report = first ? reportEnd : async () => {};
    if (type === "permission.asked") return onPermission(properties as PermissionAsked, first);
    if (type === "session.status" && properties.status?.type === "busy") {
      if (!started.has(properties.sessionID)) started.set(properties.sessionID, Date.now());
      return;
    }
    if (type === "session.error" && properties.sessionID) {
      const sessionID: string = properties.sessionID;
      // `session.idle` follows, and must not report success.
      failed.add(sessionID);
      calls.stop(sessionID);
      // A turn the user stopped needs no notice.
      if (properties.error?.name === "MessageAbortedError") return;
      const message = properties.error?.data?.message ?? properties.error?.name;
      return report(sessionID, "failed", message);
    }
    if (type === "session.idle") {
      const sessionID: string = properties.sessionID;
      calls.stop(sessionID);
      if (failed.delete(sessionID)) started.delete(sessionID);
      else await report(sessionID, "completed");
    }
  }

  return {
    config: async (config) => {
      const agents = Object.values(config.agent ?? {}) as { permission?: unknown }[];
      const common = [...DEFAULT_RULES, ...rulesFromV1(config.permission)];
      rules = [common, ...agents.map((agent) => [...common, ...rulesFromV1(agent?.permission)])];
      mcpServers = Object.keys(config.mcp ?? {}).map((name) => name.replace(/[^a-zA-Z0-9_-]/g, "_"));
    },
    "tool.execute.before": async ({ tool, sessionID, callID }, output) => {
      if (!isGated(tool) || !claimOnce(output)) return;
      const call = calls.add({ id: callID, tool, sessionID, nested: callID.includes("/"), input: output.args });
      const action = toAction(tool, output.args, directory, mcpServers);
      const decision = await calls.gate(sessionID, callContext(sessionID, tool), action, true);
      let text = blockText(decision);
      if (decision.kind === "allow") {
        // OpenCode keeps its own reference to the arguments, so they are changed in place.
        if (decision.editedArgs && !replaceContent(output.args, decision.editedArgs)) text = EDIT_NOT_APPLIED;
        call.allowed = true;
      }
      if (text !== undefined) {
        calls.finish(callID);
        // OpenCode gives the message to the model as the result of the call.
        throw new Error(text);
      }
    },
    "tool.execute.after": async ({ callID }) => calls.finish(callID),
    event: async ({ event }) => {
      // OpenCode does not wait for this hook, and a rejection would be unhandled.
      await onEvent(event).catch((error: unknown) => adapter.log("WARN", `event ${event.type} failed: ${String(error)}`));
    },
    dispose: async () => {
      calls.stop();
      await adapter.flush();
    },
  };
}

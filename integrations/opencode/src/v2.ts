import { resolve } from "node:path";
import { type CallContext, noticeText } from "@latch/client";
import type { Plugin } from "@opencode/plugin";
import { createAdapter } from "./adapter.ts";
import { blockText, type Call, Calls } from "./calls.ts";
import { canPrompt, isBuiltIn, isGated, permissionFor, toAction } from "./tools.ts";

type Context = Plugin.Context;

/** The built-in tool that does what a Code Mode program does with OpenCode's own functions, by permission. */
const SANDBOX_TOOLS: Readonly<Record<string, string>> = {
  read: "read",
  edit: "edit",
  webfetch: "webfetch",
  shell: "shell",
};

/** Whether a nested call is the one that a permission check is about, judged by its arguments. */
function names(call: Call, resource: string, directory: string): boolean {
  if (typeof call.input !== "object" || call.input === null) return false;
  return Object.values(call.input).some(
    (value) => typeof value === "string" && (value === resource || resolve(directory, value) === resolve(directory, resource)),
  );
}

/** The plugin for OpenCode 2. */
export async function setupV2(context: Context): Promise<() => Promise<void>> {
  const adapter = createAdapter(context.app.version);
  const calls = new Calls(adapter);
  const directory = context.location.directory;
  const started = new Map<string, number>();
  /** Questions about what Code Mode programs do, so that one check asked twice at once is one question. */
  const sandbox = new Map<string, ReturnType<Calls["gate"]>>();

  async function callContext(sessionID: string, agent: string | undefined, permission: string): Promise<CallContext> {
    let bypassMode = true;
    try {
      const agents = await context.agent.list();
      const rules = agents.data.find((item) => item.id === agent)?.permissions;
      if (rules) bypassMode = !canPrompt(rules, permission);
    } catch {
      // Without the rules, assume that OpenCode would not ask.
    }
    return { sessionId: sessionID, directory, bypassMode };
  }

  async function mcpServers(tool: string): Promise<string[]> {
    if (isBuiltIn(tool)) return [];
    try {
      return (await context.mcp.list()).data.map((server) => server.name.replace(/[^a-zA-Z0-9_-]/g, "_"));
    } catch {
      return [];
    }
  }

  await context.tool.hook("execute.before", async (event) => {
    if (!isGated(event.tool)) return;
    const { sessionID, messageID, id, tool, input } = event;
    const call = calls.add({ id, tool, sessionID, messageID, nested: event.codemode, input });
    const permission = event.info?.options?.permission ?? permissionFor(tool);
    const [where, servers] = await Promise.all([callContext(sessionID, event.agent, permission), mcpServers(tool)]);
    const decision = await calls.gate(sessionID, where, toAction(tool, input, directory, servers), true);
    const text = blockText(decision);
    if (text !== undefined) {
      calls.finish(id);
      // The one failure this hook may have: OpenCode gives the message to the model.
      throw new Error(text);
    }
    if (decision.kind !== "allow") return;
    if (decision.editedArgs) call.input = event.input = decision.editedArgs;
    call.allowed = true;
  });

  await context.tool.hook("execute.after", (event) => calls.finish(event.id));

  await context.permission.hook("evaluate", async (event) => {
    try {
      const { source, sessionID, action, resources } = event;
      if (source?.type !== "tool" || event.effect === "deny") return;
      const call = calls.get(source.id);
      if (call && isBuiltIn(call.tool)) {
        if (call.allowed && event.effect === "ask") event.effect = "allow";
        return;
      }
      // From here on the check can be about a call inside another one:
      // OpenCode reports it under the id of the outermost call.
      const others = calls.filter((other) => other.messageID === source.messageID && other.id !== source.id);
      if (call) {
        if (call.allowed && event.effect === "ask" && others.every((other) => other.allowed)) event.effect = "allow";
        return;
      }
      const nested = others.filter((other) => other.nested);
      const tool = Object.hasOwn(SANDBOX_TOOLS, action) ? (SANDBOX_TOOLS[action] as string) : undefined;
      const about = nested.filter((other) =>
        tool === undefined
          ? other.tool === action
          : permissionFor(other.tool) === action &&
            resources.length > 0 &&
            resources.every((resource) => names(other, resource, directory)),
      );
      if (about.length > 0) {
        if (event.effect === "ask" && about.every((other) => other.allowed)) event.effect = "allow";
        return;
      }
      if (tool === undefined) return;

      // The program itself reads, writes or fetches. No tool hook reports
      // that, so this check is the only place to ask.
      const args = { ...event.metadata, resources };
      const key = JSON.stringify([source.id, action, args]);
      let question = sandbox.get(key);
      if (!question) {
        const resource = resources[0];
        const subject = tool === "shell" ? { command: resource } : tool === "webfetch" ? { url: resource } : { path: resource };
        const input = { ...args, ...subject };
        question = callContext(sessionID, event.agent, action).then((where) =>
          calls.gate(sessionID, where, toAction(tool, input, directory, []), false),
        );
        sandbox.set(key, question);
        void question.finally(() => sandbox.delete(key));
      }
      const decision = await question;
      const text = blockText(decision);
      if (text !== undefined) {
        event.effect = "deny";
        event.message = text;
      } else if (decision.kind === "allow" && event.effect === "ask") {
        event.effect = "allow";
      }
    } catch (error) {
      // An error here would end the turn.
      adapter.log("ERROR", `permission hook failed: ${error instanceof Error ? error.name : "unknown error"}`);
    }
  });

  /** Reports the end of a turn, for sessions of this directory that a person started. */
  async function report(sessionID: string, outcome: "completed" | "failed", message?: string): Promise<void> {
    const start = started.get(sessionID);
    started.delete(sessionID);
    const session = await context.session.get({ sessionID });
    if (session.parentID !== undefined || session.location.directory !== directory) return;
    const text = noticeText(message);
    const summary = { outcome, ...(text && { message: text }), ...(start && { duration_ms: Date.now() - start }) };
    adapter.notify({ sessionId: sessionID, directory, bypassMode: false }, { kind: "run_complete", summary });
  }

  const stop = new AbortController();
  const listening = (async () => {
    const events = context.event.subscribe({
      signal: stop.signal,
      types: [
        "session.execution.started",
        "session.execution.succeeded",
        "session.execution.failed",
        "session.execution.interrupted",
      ],
    });
    for await (const event of events) {
      const { sessionID } = event.data;
      if (event.type === "session.execution.started") {
        started.set(sessionID, Date.now());
        continue;
      }
      calls.stop(sessionID);
      // A turn the user stopped needs no notice.
      if (event.type === "session.execution.interrupted") started.delete(sessionID);
      else if (event.type === "session.execution.failed") await report(sessionID, "failed", event.data.error.message).catch(() => {});
      else await report(sessionID, "completed").catch(() => {});
    }
  })().catch((error: unknown) => {
    if (!stop.signal.aborted) adapter.log("WARN", `events are not available: ${String(error)}`);
  });

  return async () => {
    stop.abort();
    calls.stop();
    await Promise.all([listening, adapter.flush()]);
  };
}

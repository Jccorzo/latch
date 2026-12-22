import type { Hooks, PluginInput } from "@opencode-ai/plugin";
import plugin from "../dist/latch.js";

/** Runs `body` with the environment the plugin reads when it starts. */
export async function withEnv<T>(env: Record<string, string>, body: () => Promise<T>): Promise<T> {
  const before = { ...process.env };
  Object.assign(process.env, env);
  try {
    return await body();
  } finally {
    for (const key of Object.keys(env)) {
      if (before[key] === undefined) delete process.env[key];
      else process.env[key] = before[key];
    }
  }
}

type Effect = "allow" | "ask" | "deny";
/** One permission check a tool makes while it runs. */
export interface Check {
  action: string;
  resources: string[];
  metadata?: Record<string, unknown>;
  effect: Effect;
}
/** What came of a call: the result, or the error the model reads. */
export interface Ran {
  input?: any;
  error?: string;
  prompted: boolean;
}

/** An asynchronous queue, as OpenCode's event stream looks to a plugin. */
class Events {
  readonly #items: any[] = [];
  #wake: () => void = () => {};
  push(event: any) {
    this.#items.push(event);
    this.#wake();
  }
  async *stream(signal: AbortSignal) {
    signal.addEventListener("abort", () => this.#wake());
    while (!signal.aborted) {
      if (this.#items.length > 0) yield this.#items.shift();
      else await new Promise<void>((resolve) => (this.#wake = resolve));
    }
  }
}

/**
 * Calls the hooks in the order OpenCode 2.6.7 does (`packages/core/src/tool.ts`,
 * `permission.ts` and `plugin/hooks.ts`): `execute.before`, then the tool with
 * its permission checks, then `execute.after`. A rejection of `execute.before`
 * is the tool's error. A rejection of any other hook is a defect, so it is
 * thrown here.
 */
export class HostV2 {
  readonly directory: string;
  readonly events = new Events();
  permissions: { action: string; resource: string; effect: Effect }[] = [{ action: "*", resource: "*", effect: "allow" }];
  parentID: string | undefined;
  dispose: () => Promise<void> = async () => {};
  readonly #hooks = new Map<string, (event: any) => Promise<void> | void>();
  #next = 1;

  constructor(directory: string) {
    this.directory = directory;
  }

  static async start(home: string, directory: string, env: Record<string, string> = {}): Promise<HostV2> {
    const host = new HostV2(directory);
    const hook = (domain: string) => async (name: string, callback: any) => {
      host.#hooks.set(`${domain}.${name}`, callback);
      return { dispose: async () => {} };
    };
    const context = {
      app: { name: "opencode", version: "2.6.7", channel: "latest" },
      location: { directory },
      agent: { list: async () => ({ data: [{ id: "build", permissions: host.permissions }] }) },
      mcp: { list: async () => ({ data: [{ name: "my.db" }] }) },
      tool: { hook: hook("tool") },
      permission: { hook: hook("permission") },
      event: { subscribe: ({ signal }: { signal: AbortSignal }) => host.events.stream(signal) },
      session: { get: async () => ({ parentID: host.parentID, location: { directory } }) },
    };
    const setup = plugin.setup as unknown as (context: unknown) => Promise<() => Promise<void>>;
    host.dispose = await withEnv({ LATCH_HOME: home, ...env }, () => setup(context));
    return host;
  }

  callID(): string {
    return `call_${this.#next++}`;
  }

  /** Runs a permission check. Returns the error for the model, or undefined when the action may go on. */
  async check(id: string, messageID: string, check: Check): Promise<{ error?: string; prompted: boolean }> {
    if (check.effect === "deny") return { error: "denied by configuration", prompted: false };
    const event: any = { ...check, sessionID: "ses_1", agent: "build", source: { type: "tool", messageID, id } };
    await this.#hooks.get("permission.evaluate")!(event);
    if (event.effect === "deny") return { error: event.message ?? "denied", prompted: false };
    return { prompted: event.effect === "ask" };
  }

  /** Runs a tool call. `body` is the tool itself; `outer` is the Code Mode call that makes this one. */
  async run(
    tool: string,
    input: any,
    options: { checks?: Check[]; messageID?: string; outer?: string; body?: (id: string) => Promise<void> } = {},
  ): Promise<Ran> {
    const { checks = [], messageID = "msg_1", outer, body } = options;
    const id = this.callID();
    const event: any = { tool, codemode: outer !== undefined, sessionID: "ses_1", agent: "build", messageID, id, input };
    try {
      await this.#hooks.get("tool.execute.before")!(event);
    } catch (error) {
      return { error: (error as Error).message, prompted: false };
    }
    const ran: Ran = { input: event.input, prompted: false };
    for (const check of checks) {
      const result = await this.check(outer ?? id, messageID, check);
      ran.prompted ||= result.prompted;
      if (result.error !== undefined) ran.error ??= result.error;
    }
    if (ran.error === undefined) await body?.(id);
    await this.#hooks.get("tool.execute.after")!({ ...event, status: ran.error === undefined ? "completed" : "error" });
    return ran;
  }

  emit(type: string, data: object = {}): void {
    this.events.push({ type, data: { sessionID: "ses_1", ...data } });
  }
}

/**
 * Calls the hooks in the order OpenCode 1.19.6 does
 * (`packages/opencode/src/session/tools.ts` and `plugin/index.ts`). The
 * arguments object stays the same one, a rejection of `tool.execute.before` is
 * the tool's error, and `permission.ask` is never called.
 */
export class HostV1 {
  hooks: Hooks = {};
  parentID: string | undefined;
  /** Answers the plugin gave to prompts. */
  readonly replies: { sessionID: string; permissionID: string; response: string }[] = [];
  #next = 1;

  static async start(home: string, directory: string, config: object = {}, env: Record<string, string> = {}): Promise<HostV1> {
    const host = new HostV1();
    const client = {
      session: { get: async () => ({ data: { parentID: host.parentID } }) },
      postSessionIdPermissionsPermissionId: async ({ path, body }: any) => {
        host.replies.push({ sessionID: path.id, permissionID: path.permissionID, response: body.response });
        return { data: true };
      },
    };
    const input = { client, directory, worktree: directory } as unknown as PluginInput;
    host.hooks = await withEnv({ LATCH_HOME: home, ...env }, () => plugin.server(input));
    await host.hooks.config?.(config);
    return host;
  }

  emit(type: string, properties: object): void {
    // Not awaited, as in OpenCode.
    void this.hooks.event!({ event: { type, properties } as any });
  }

  /** Runs a tool call. `ask` is the permission OpenCode prompts for while the tool runs. */
  async run(tool: string, args: any, options: { ask?: string; id?: string; source?: string } = {}): Promise<Ran> {
    const callID = options.id ?? `call_${this.#next++}`;
    try {
      await this.hooks["tool.execute.before"]!({ tool, sessionID: "ses_1", callID }, { args });
    } catch (error) {
      return { error: (error as Error).message, prompted: false };
    }
    let prompted = false;
    if (options.ask) {
      const before = this.replies.length;
      const tool = { messageID: "msg_1", callID: options.source ?? callID };
      this.emit("permission.asked", { id: `per_${callID}`, sessionID: "ses_1", permission: options.ask, patterns: ["*"], metadata: {}, always: [], tool });
      await new Promise((resolve) => setTimeout(resolve, 20));
      prompted = this.replies.length === before;
    }
    await this.hooks["tool.execute.after"]?.({ tool, sessionID: "ses_1", callID, args }, { title: "", output: "", metadata: {} });
    return { input: args, prompted };
  }
}


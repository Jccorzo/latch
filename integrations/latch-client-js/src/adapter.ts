import { appendFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  gateOrFallThrough,
  type GateResult,
  latchHome,
  notifyOrIgnore,
  socketPath,
} from "./client.ts";
import type { ActionInput, AdapterId, AgentInfo, Capabilities, GateOutcome, Notice } from "./protocol.ts";
import { type WorkspaceLabels, workspaceLabels } from "./workspace.ts";

/** Told to the agent when an edit made on the phone cannot be used. */
export const EDIT_NOT_APPLIED =
  "Latch: the user approved a changed version of this call, but the change could not be applied, so the call was " +
  "not run. Ask the user what to run instead.";

/** The text the model reads for a `deny`. The same wording as the Claude Code adapter. */
export function denyText(outcome: GateOutcome): string {
  const reason = outcome.reason?.trim();
  switch (outcome.decided_by) {
    case "phone":
    case "local":
      return reason ? `User feedback via Latch: ${reason}` : "The user denied this action via Latch.";
    case "policy":
      return reason ? `Blocked by the user's Latch policy: ${reason}` : "Blocked by the user's Latch policy.";
    case "timeout":
      return reason
        ? `Latch: the user did not answer in time. ${reason}`
        : "Latch: the user did not answer in time, so this action was not approved. Stop here and summarise what " +
            "you were about to do.";
    default:
      return reason ? `Denied by Latch: ${reason}` : "Denied by Latch.";
  }
}

/** Told to the agent when its turn was stopped while the call waited for an answer. */
export const CANCELLED = "Latch: the turn was stopped while this call waited for an answer, so it was not run.";

/** What to do with a tool call after asking Latch. */
export type Decision =
  /** Run it. `editedArgs` replaces the arguments when present. */
  | { kind: "allow"; editedArgs?: Record<string, unknown> }
  /** Do not run it. `text` is for the model. */
  | { kind: "deny"; text: string }
  /** Latch has no opinion: do what the harness does without Latch. */
  | { kind: "none" }
  /** The turn was stopped while the call waited. Do not run it. */
  | { kind: "cancelled" };

/** Turns a gate result into what the plugin has to do. */
export function decide(result: GateResult, canEditArgs: boolean): Decision {
  if (!result.opinion) return { kind: result.error.kind === "aborted" ? "cancelled" : "none" };
  const { outcome } = result;
  if (outcome.verdict === "deny") return { kind: "deny", text: denyText(outcome) };
  if (outcome.verdict === "ask") return { kind: "none" };
  if (outcome.edited_args === undefined) return { kind: "allow" };
  // Running the original arguments would run something the user changed.
  const edited = outcome.edited_args;
  if (!canEditArgs || typeof edited !== "object" || edited === null || Array.isArray(edited)) {
    return { kind: "deny", text: EDIT_NOT_APPLIED };
  }
  return { kind: "allow", editedArgs: edited as Record<string, unknown> };
}

/**
 * Replaces the content of `target` with that of `source`, for harnesses that
 * only see changes made to the object they passed. Returns false when the
 * object cannot be changed.
 */
export function replaceContent(target: unknown, source: Record<string, unknown>): boolean {
  if (typeof target !== "object" || target === null || Array.isArray(target)) return false;
  try {
    const record = target as Record<string, unknown>;
    for (const key of Object.keys(record)) if (!Object.hasOwn(source, key)) delete record[key];
    Object.assign(record, source);
    return true;
  } catch {
    return false;
  }
}

/**
 * The name to send for a tool that is not built into the harness. The policy
 * treats names with `mcp__` or `:` as unknown tools. Without that, a plugin's
 * tool with the name of a known safe tool would be scored as that tool.
 */
export function foreignToolName(harness: string, name: string, mcpServers: readonly string[] = []): string {
  if (name.startsWith("mcp__")) return name;
  const server = mcpServers
    .filter((candidate) => name.startsWith(`${candidate}_`))
    .sort((a, b) => b.length - a.length)[0];
  return server === undefined ? `${harness}:${name}` : `mcp__${server}__${name.slice(server.length + 1)}`;
}

/** Longest notice text sent, in characters. */
const MAX_NOTICE_CHARS = 2000;

/** Cuts long text for a notice. Returns undefined for empty text. */
export function noticeText(text: unknown): string | undefined {
  if (typeof text !== "string" || text.trim() === "") return undefined;
  const characters = [...text.trim()];
  return characters.length <= MAX_NOTICE_CHARS ? characters.join("") : `${characters.slice(0, MAX_NOTICE_CHARS).join("")}…`;
}

const CLAIMS = Symbol.for("latch.claims");

/**
 * True for the first caller only. A harness can load the plugin twice, once
 * from the user's directory and once from the project's. It passes the same
 * object to both copies, and only the first one may act on it.
 */
export function claimOnce(object: object): boolean {
  const shared = globalThis as { [CLAIMS]?: WeakSet<object> };
  const claims = (shared[CLAIMS] ??= new WeakSet());
  if (claims.has(object)) return false;
  claims.add(object);
  return true;
}

export interface AdapterOptions {
  adapter: AdapterId;
  harness: string;
  version?: string;
  /** Limit for one gate, unless `LATCH_GATE_TIMEOUT_MS` is set. */
  gateTimeoutMs: number;
  /** Name for the log and for `hello`. */
  client: string;
  env?: NodeJS.ProcessEnv;
}

/** What differs between two calls of the same adapter. */
export interface CallContext {
  sessionId: string | undefined;
  /** The directory the agent works in. */
  directory: string | undefined;
  /** Whether the harness would run the call without asking anybody. */
  bypassMode: boolean;
}

const NOTIFY_TIMEOUT_MS = 6000;
const MAX_LOG_BYTES = 1024 * 1024;

/** The parts that all harness plugins share. No method throws. */
export class Adapter {
  readonly gateTimeoutMs: number;
  readonly #options: AdapterOptions;
  readonly #home: string;
  readonly #forcedBypass: boolean | undefined;
  readonly #sending = new Set<Promise<unknown>>();

  constructor(options: AdapterOptions) {
    const env = options.env ?? process.env;
    this.#options = options;
    this.#home = latchHome(env);
    this.gateTimeoutMs = positiveNumber(env.LATCH_GATE_TIMEOUT_MS) ?? options.gateTimeoutMs;
    this.#forcedBypass = env.LATCH_BYPASS_MODE === "1" ? true : env.LATCH_BYPASS_MODE === "0" ? false : undefined;
  }

  /** Asks about one tool call. */
  async gate(
    context: CallContext,
    action: ActionInput,
    capabilities: Capabilities,
    signal?: AbortSignal,
  ): Promise<Decision> {
    try {
      const request = { agent: this.#agent(context), action, capabilities };
      const result = await gateOrFallThrough(request, {
        client: this.#options.client,
        socket: socketPath(this.#home),
        timeoutMs: this.gateTimeoutMs,
        ...(signal && { signal }),
      });
      if (result.opinion) {
        this.log("INFO", `gate ${action.tool}: ${result.outcome.verdict} (${result.outcome.decided_by})`);
      } else {
        this.log("WARN", `gate ${action.tool}: no decision: ${result.error.message}`);
      }
      return decide(result, capabilities.can_edit_args);
    } catch (error) {
      this.log("ERROR", `gate ${action.tool}: no decision: ${String(error)}`);
      return { kind: "none" };
    }
  }

  /** Sends a notice in the background. {@link flush} waits for it. */
  notify(context: CallContext, notice: Notice): void {
    const sending = (async () => {
      const error = await notifyOrIgnore(this.#agent(context), notice, {
        client: this.#options.client,
        socket: socketPath(this.#home),
        timeoutMs: NOTIFY_TIMEOUT_MS,
      });
      if (error) this.log("WARN", `notice ${notice.kind} was not sent: ${error.message}`);
    })().catch(() => {});
    this.#sending.add(sending);
    void sending.then(() => this.#sending.delete(sending));
  }

  /** Waits until the notices sent so far are delivered or given up. */
  async flush(): Promise<void> {
    await Promise.all([...this.#sending]);
  }

  /**
   * Adds a line to `logs/hooks.log` in the Latch home directory, the file the
   * other adapters use. Never pass arguments, commands or message text: they
   * can hold secrets.
   */
  log(level: "INFO" | "WARN" | "ERROR", message: string): void {
    try {
      const path = join(this.#home, "logs", "hooks.log");
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      if ((statSync(path, { throwIfNoEntry: false })?.size ?? 0) > MAX_LOG_BYTES) renameSync(path, `${path}.1`);
      const line = message.replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, 2000);
      const text = `${new Date().toISOString()} ${process.pid} ${level} ${this.#options.harness}: ${line}\n`;
      appendFileSync(path, text, { mode: 0o600 });
    } catch {
      // Losing a log line must not matter to the harness.
    }
  }

  #agent(context: CallContext): AgentInfo {
    const { adapter, harness, version } = this.#options;
    const labels: WorkspaceLabels = context.directory ? workspaceLabels(context.directory) : {};
    return {
      adapter,
      harness,
      ...(version && { version }),
      session_id: context.sessionId || "unknown",
      ...labels,
      bypass_mode: this.#forcedBypass ?? context.bypassMode,
    };
  }
}

function positiveNumber(text: string | undefined): number | undefined {
  const value = Number(text);
  // setTimeout cannot wait longer than this.
  return text && Number.isFinite(value) && value > 0 ? Math.min(value, 2 ** 31 - 1) : undefined;
}

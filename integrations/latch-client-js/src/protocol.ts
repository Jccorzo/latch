/**
 * The local protocol between the harness plugins and `latchd`, as described in
 * `docs/protocol/06-local.md`. Everything that depends on the protocol version
 * is in this file.
 */

import { randomBytes } from "node:crypto";

/**
 * The protocol versions this client can speak, best first. `hello` offers the
 * first one; when the daemon does not speak it, the next one is tried.
 *
 * To support a new version: put its number in front, and add its operations
 * and fields below.
 */
export const SUPPORTED_PROTOCOL_VERSIONS: readonly number[] = [1];

/** Which adapter sends the request. `A1` is OpenCode, `A3` is Pi and omp. */
export type AdapterId = "A1" | "A2" | "A3" | "A4";

/** The agent session a request belongs to. */
export interface AgentInfo {
  adapter: AdapterId;
  /** Name of the harness, such as `opencode`. */
  harness: string;
  version?: string;
  session_id: string;
  repo_name?: string;
  /** Branch or worktree name. */
  worktree?: string;
  /** True when the harness would run the action without asking anybody. */
  bypass_mode: boolean;
  /** The sub-agent that acts, when the harness names it. */
  agent_id?: string;
  /** What kind of sub-agent it is. */
  agent_type?: string;
}

/** The tool call to decide about, exactly as the harness would run it. */
export interface ActionInput {
  tool: string;
  /** The command line, for shell tools only. */
  command?: string;
  args?: unknown;
  cwd?: string;
}

/** What the harness can do with an answer. */
export interface Capabilities {
  can_block: boolean;
  can_steer: boolean;
  can_edit_args: boolean;
  can_cancel: boolean;
}

/** A request for a decision. */
export interface GateRequest {
  agent: AgentInfo;
  action: ActionInput;
  capabilities: Capabilities;
}

export type Verdict = "allow" | "deny" | "ask";

/** Who or what decided. A newer daemon may send values not listed here. */
export type DecidedBy =
  | "policy"
  | "phone"
  | "local"
  | "present"
  | "timeout"
  | "offline"
  | "quota"
  /** A phone was told, and nobody was asked. */
  | "cannot_block"
  /** No phone is paired. */
  | "no_device"
  | "withdrawn"
  | (string & {});

/** The daemon's answer to a gate request. */
export interface GateOutcome {
  verdict: Verdict;
  decided_by: DecidedBy;
  reason?: string;
  /** The arguments to run with instead of the original ones. */
  edited_args?: unknown;
  event_id?: string;
  /** The user stopped the whole run from a phone. Only with `deny`. */
  stop_run?: true;
}

/** Something the user should know, which needs no decision. */
export type Notice =
  | {
      kind: "run_complete";
      summary: { outcome: "completed" | "failed" | "cancelled"; message?: string; duration_ms?: number };
    }
  | { kind: "loop_detected"; info: { kind: "repeat" | "hang" | "burn"; detail: string; repeat_count?: number } }
  | { kind: "attention"; message: string };

/** The operations of protocol version 1 that plugins use. */
export type Operation =
  | { op: "hello"; client: string; local_protocol_version: number }
  | ({ op: "gate"; max_wait_ms?: number; withdraw_key?: string } & GateRequest)
  | { op: "withdraw"; withdraw_key: string }
  | { op: "notify"; agent: AgentInfo; notice: Notice; capabilities?: Capabilities };

/**
 * A new withdraw key for one gate request: 256 random bits as 43 characters
 * of base64url. Whoever holds the key can take the request back, so keep it
 * in memory only: never in a log, a file or an environment variable.
 */
export function newWithdrawKey(): string {
  return randomBytes(32).toString("base64url");
}

/** One reply line. */
export interface Reply {
  id: string;
  result: string;
  [key: string]: unknown;
}

/**
 * Encodes one request line. The id comes first, because the daemon reads it
 * from the start of the line when the rest cannot be parsed.
 */
export function encodeRequest(id: string, operation: Operation): string {
  return `${JSON.stringify({ id, ...operation })}\n`;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Decodes one reply line. Returns undefined for anything that is not a reply. */
export function decodeReply(line: string): Reply | undefined {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (!isObject(value) || typeof value.id !== "string" || typeof value.result !== "string") return undefined;
  return value as Reply;
}

/**
 * Reads the outcome out of a gate reply. Returns undefined when it is missing
 * or when the verdict is one this client does not know: a verdict must never
 * be guessed.
 */
export function readOutcome(reply: Reply): GateOutcome | undefined {
  const outcome = reply.outcome;
  if (reply.result !== "gate" || !isObject(outcome)) return undefined;
  const { verdict, decided_by, reason, edited_args, event_id, stop_run } = outcome;
  if (verdict !== "allow" && verdict !== "deny" && verdict !== "ask") return undefined;
  if (typeof decided_by !== "string") return undefined;
  return {
    verdict,
    decided_by,
    ...(typeof reason === "string" && { reason }),
    ...(edited_args !== undefined && edited_args !== null && { edited_args }),
    ...(typeof event_id === "string" && { event_id }),
    ...(verdict === "deny" && stop_run === true && { stop_run }),
  };
}

// The JSON lines, without any input or output.
//
// Reading is lenient on purpose: a word or field that a newer daemon adds
// must not turn a whole answer into an error. An unknown verdict becomes
// "no_opinion".

import { launchedBy } from "./interim.js";
import {
  type Agent,
  type ApprovalRequest,
  type Decision,
  LatchUnavailable,
  type Notice,
  type Status,
} from "./types.js";

/** The versions of the local protocol this package speaks, newest first. */
export const VERSIONS: readonly number[] = [0];

/** Longest answer accepted, in bytes. */
export const MAX_LINE = 32 * 1024 * 1024;

export interface Identity {
  name: string;
  version: string;
}

/** The fields of a request, without its `id`. */
export type Fields = { op: string } & Record<string, unknown>;

type Json = Record<string, unknown>;

function asObject(value: unknown): Json {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};
}

function asText(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

export function encode(id: string, fields: Fields): string {
  // The `id` goes first: the daemon reads it from the start of a line that
  // is too long. JSON.stringify escapes line feeds.
  return `${JSON.stringify({ id, ...fields })}\n`;
}

export function hello(who: Identity, version: number): Fields {
  return { op: "hello", client: `${who.name}/${who.version}`, local_protocol_version: version };
}

function agentObject(who: Identity, agent: Agent): Json {
  return {
    adapter: "embed",
    harness: agent.harness ?? who.name,
    version: agent.harness === undefined ? who.version : agent.harnessVersion,
    session_id: agent.sessionId,
    repo_name: agent.repository,
    worktree: agent.worktree,
    launched_by: launchedBy(who.name, agent),
    bypass_mode: agent.withoutOwnPrompt === true,
  };
}

/** The `gate` request. `maxWaitMs` is the time left for an answer. */
export function gate(who: Identity, request: ApprovalRequest, maxWaitMs: number): Fields {
  const { diff } = request;
  return {
    op: "gate",
    agent: agentObject(who, request.agent),
    action: {
      tool: request.tool,
      command: request.command,
      args: request.args ?? undefined,
      cwd: request.directory,
    },
    capabilities: {
      can_block: true,
      can_steer: true,
      can_edit_args: request.acceptEditedArgs === true && request.args != null,
      can_cancel: false,
    },
    diff: diff && {
      files_changed: diff.filesChanged,
      insertions: diff.insertions,
      deletions: diff.deletions,
      inline_hunks:
        diff.text === undefined
          ? undefined
          : { encoding: "plain", data: Buffer.from(diff.text, "utf8").toString("base64url") },
    },
    max_wait_ms: Math.max(0, Math.floor(maxWaitMs)),
  };
}

function wireNotice(notice: Notice): Json {
  switch (notice.kind) {
    case "finished":
      return {
        kind: "run_complete",
        summary: {
          outcome: notice.outcome,
          message: notice.message,
          duration_ms: notice.durationMs === undefined ? undefined : Math.max(0, Math.round(notice.durationMs)),
        },
      };
    case "attention":
      return { kind: "attention", message: notice.message };
    case "stuck":
      return {
        kind: "loop_detected",
        info: { kind: notice.reason === "budget" ? "burn" : notice.reason, detail: notice.detail },
      };
  }
}

export function notify(who: Identity, agent: Agent, notice: Notice): Fields {
  return { op: "notify", agent: agentObject(who, agent), notice: wireNotice(notice) };
}

export const status: Fields = { op: "status" };

/** Reads one line. `undefined` when it answers another request. */
export function answerTo(id: string, line: string): Json | undefined {
  let answer: Json;
  try {
    answer = asObject(JSON.parse(line));
  } catch {
    throw new LatchUnavailable("failed", "the daemon's answer could not be read");
  }
  // The daemon answers with an empty `id` when it could not find ours.
  const ours = answer.id === id || (answer.id === "" && answer.result === "error");
  return ours ? answer : undefined;
}

function unexpected(answer: Json): LatchUnavailable {
  return new LatchUnavailable(
    "failed",
    answer.result === "error"
      ? `the daemon refused the request: ${String(answer.message)}`
      : `the daemon gave an unexpected answer: ${String(answer.result)}`,
  );
}

/** What the daemon said to `hello`: its version, or why it refused ours. */
export function readGreeting(answer: Json): { daemonVersion: string } | { refused: string } {
  if (answer.result === "error" && answer.code === "unsupported_version") {
    return { refused: asText(answer.message) ?? "" };
  }
  if (answer.result !== "hello") throw unexpected(answer);
  if (!VERSIONS.includes(answer.local_protocol_version as number)) {
    return { refused: `it speaks version ${String(answer.local_protocol_version)}` };
  }
  return { daemonVersion: asText(answer.daemon_version) ?? "" };
}

export function readOk(answer: Json): void {
  if (answer.result !== "ok") throw unexpected(answer);
}

export function readDecision(answer: Json, acceptEditedArgs: boolean): Decision {
  const outcome = answer.outcome;
  if (answer.result !== "gate" || typeof outcome !== "object" || outcome === null) {
    return { verdict: "no_opinion", source: "unavailable", error: unexpected(answer) };
  }
  const { verdict, decided_by, reason, edited_args, event_id } = outcome as Json;
  const from = { source: asText(decided_by) ?? "", eventId: asText(event_id) };
  const edited = edited_args !== undefined && edited_args !== null;
  if (verdict === "allow" && !edited) return { verdict: "allow", ...from };
  if (verdict === "allow" && acceptEditedArgs) return { verdict: "allow_edited", args: edited_args, ...from };
  if (verdict === "deny") return { verdict: "deny", message: asText(reason), ...from };
  // `ask`; a verdict this package does not know; or an approval of other
  // arguments than the caller would run.
  return { verdict: "no_opinion", ...from };
}

export function readStatus(answer: Json): Status {
  if (answer.result !== "status") throw unexpected(answer);
  const raw = asObject(answer.status);
  const { away, relay_connected: relayConnected } = raw;
  if (typeof away !== "boolean" || typeof relayConnected !== "boolean") {
    throw new LatchUnavailable("failed", "the daemon's status could not be read");
  }
  const list = (value: unknown): Json[] => (Array.isArray(value) ? value.map(asObject) : []);
  const devices = list(raw.devices).map((device) => ({
    deviceId: asText(device.device_id) ?? "",
    label: asText(device.label) ?? "",
    platform: asText(device.platform) ?? "",
  }));
  return {
    daemonVersion: asText(raw.daemon_version) ?? "",
    relayConnected,
    awayMode: asText(raw.away_mode) ?? "",
    away,
    devices,
    pending: list(raw.pending).map((item) => ({
      eventId: asText(item.event_id) ?? "",
      harness: asText(item.harness) ?? "",
      tool: asText(item.tool) ?? "",
      command: asText(item.command),
      riskLevel: asText(item.risk_level) ?? "",
      expiresAtUnixMs: typeof item.expires_at_unix_ms === "number" ? item.expires_at_unix_ms : 0,
    })),
    asksPhone: away && relayConnected && devices.length > 0,
  };
}

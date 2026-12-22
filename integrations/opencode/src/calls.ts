import { type ActionInput, type Adapter, CANCELLED, type CallContext, type Decision } from "@latch/client";

/** A tool call that Latch was asked about and that has not finished yet. */
export interface Call {
  id: string;
  tool: string;
  sessionID: string;
  messageID?: string;
  /** Called by a Code Mode program. */
  nested: boolean;
  input: unknown;
  /** True once Latch allowed the call. */
  allowed: boolean;
}

/** Calls remembered at most. Calls end, so this is only reached when OpenCode does not report the end of many. */
const MAX_CALLS = 1000;

/** The tool calls under way in one plugin instance. */
export class Calls {
  readonly #calls = new Map<string, Call>();
  readonly #waiting = new Map<AbortController, string>();
  readonly #adapter: Adapter;

  constructor(adapter: Adapter) {
    this.#adapter = adapter;
  }

  add(call: Omit<Call, "allowed">): Call {
    if (this.#calls.size >= MAX_CALLS) this.#calls.delete(this.#calls.keys().next().value as string);
    const added = { ...call, allowed: false };
    this.#calls.set(call.id, added);
    return added;
  }

  get(id: string): Call | undefined {
    return this.#calls.get(id);
  }

  filter(condition: (call: Call) => boolean): Call[] {
    return [...this.#calls.values()].filter(condition);
  }

  finish(id: string): void {
    this.#calls.delete(id);
  }

  /** Asks Latch, and stops asking when the session's turn is stopped. */
  async gate(sessionID: string, context: CallContext, action: ActionInput, canEdit: boolean): Promise<Decision> {
    const controller = new AbortController();
    this.#waiting.set(controller, sessionID);
    try {
      const capabilities = { can_block: true, can_steer: true, can_edit_args: canEdit, can_cancel: false };
      return await this.#adapter.gate(context, action, capabilities, controller.signal);
    } finally {
      this.#waiting.delete(controller);
    }
  }

  /** Withdraws the open questions of a session, or of all sessions, and forgets their calls. */
  stop(sessionID?: string): void {
    for (const [controller, session] of [...this.#waiting]) {
      if (sessionID === undefined || session === sessionID) controller.abort();
    }
    for (const call of [...this.#calls.values()]) {
      if (sessionID === undefined || call.sessionID === sessionID) this.#calls.delete(call.id);
    }
  }
}

/** The text to block a call with, or undefined when it may go on. */
export function blockText(decision: Decision): string | undefined {
  if (decision.kind === "deny") return decision.text;
  return decision.kind === "cancelled" ? CANCELLED : undefined;
}

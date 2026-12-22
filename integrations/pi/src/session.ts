import {
  type ActionInput,
  Adapter,
  type AdapterOptions,
  type CallContext,
  CANCELLED,
  type Decision,
  noticeText,
} from "@latch/client";

declare const LATCH_PLUGIN_VERSION: string;

/** The parts of a message that the end of a turn is judged by. Pi and omp have the same ones. */
interface MessageLike {
  role?: string;
  content?: unknown;
  stopReason?: string;
  errorMessage?: string;
}

/** The parts of the context both hosts pass to every handler. */
export interface HostContext {
  cwd: string;
  sessionManager: { getSessionId(): string };
}

/** What the Pi and the omp extension share. */
export class Session {
  readonly adapter: Adapter;
  readonly #waiting = new Set<AbortController>();
  #startedAt: number | undefined;
  #last: MessageLike | undefined;

  constructor(options: Omit<AdapterOptions, "adapter" | "client">) {
    this.adapter = new Adapter({ ...options, adapter: "A3", client: `latch-pi/${LATCH_PLUGIN_VERSION}` });
  }

  /** Asks Latch about one call. Never throws: a throwing handler would block the call. */
  async gate(ctx: HostContext, action: ActionInput, canEdit: boolean, signal?: AbortSignal): Promise<Decision> {
    const controller = new AbortController();
    const abort = () => controller.abort();
    this.#waiting.add(controller);
    signal?.addEventListener("abort", abort, { once: true });
    if (signal?.aborted) abort();
    try {
      const capabilities = { can_block: true, can_steer: true, can_edit_args: canEdit, can_cancel: false };
      return await this.adapter.gate(this.#context(ctx), action, capabilities, controller.signal);
    } finally {
      this.#waiting.delete(controller);
      signal?.removeEventListener("abort", abort);
    }
  }

  /** Withdraws the open questions. */
  stop(): void {
    for (const controller of [...this.#waiting]) controller.abort();
  }

  /** Marks the start of a turn. Continuations of the same turn do not move it. */
  started(): void {
    this.#startedAt ??= Date.now();
  }

  /** Remembers how the agent loop ended. A retry can still follow. */
  ended(messages: readonly unknown[]): void {
    this.stop();
    this.#last = (messages as readonly MessageLike[]).findLast((message) => message.role === "assistant");
  }

  /** Reports the end of the turn. Turns the user stopped are not reported. */
  settled(ctx: HostContext, report: boolean, aborted = false): void {
    const [last, startedAt] = [this.#last, this.#startedAt];
    this.#last = this.#startedAt = undefined;
    if (!report || aborted || last?.stopReason === "aborted") return;
    const failed = last?.stopReason === "error";
    const message = noticeText(failed ? last.errorMessage : textOf(last?.content));
    this.adapter.notify(this.#context(ctx), {
      kind: "run_complete",
      summary: {
        outcome: failed ? "failed" : "completed",
        ...(message && { message }),
        ...(startedAt && { duration_ms: Date.now() - startedAt }),
      },
    });
  }

  async shutdown(): Promise<void> {
    this.stop();
    await this.adapter.flush();
  }

  /** Pi never asks, and omp does not by default. `LATCH_BYPASS_MODE=0` says otherwise. */
  #context(ctx: HostContext): CallContext {
    return { sessionId: ctx.sessionManager.getSessionId(), directory: ctx.cwd, bypassMode: true };
  }
}

/** The result that blocks a call, or undefined when it may go on. */
export function blocked(decision: Decision): { block: true; reason: string } | undefined {
  if (decision.kind === "deny") return { block: true, reason: decision.text };
  return decision.kind === "cancelled" ? { block: true, reason: CANCELLED } : undefined;
}

function textOf(content: unknown): string | undefined {
  if (!Array.isArray(content)) return undefined;
  const parts = content as { type?: string; text?: string }[];
  return parts.flatMap((part) => (part.type === "text" && part.text ? [part.text] : [])).join("\n");
}

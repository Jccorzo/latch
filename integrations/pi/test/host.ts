import latch from "../dist/latch.js";

type Handler = (event: any, ctx: any) => any;

export interface Ran {
  input?: any;
  /** The error result the model reads. */
  error?: string;
  /** omp only: the call was left to omp's own approval prompt. */
  prompted?: boolean;
}

/**
 * Calls the extension the way Pi 1.11.0 (`core/extensions/runner.ts`,
 * `emitToolCall`) and omp 19.8.9 (`extensibility/extensions/runner.ts`) do:
 *
 * - A handler that throws blocks the call.
 * - Pi runs the call with the object in the event. omp runs it with the
 *   returned `input`, or with the original arguments.
 * - omp also blocks the call when the handler takes longer than its limit, and
 *   asks for its own approval afterwards when it is set up to.
 */
export class Host {
  readonly kind: "pi" | "omp";
  readonly abort = new AbortController();
  readonly ctx: any;
  approvals = false;
  toolCallTimeoutMs = 30_000;
  readonly #handlers = new Map<string, Handler[]>();
  #approved: string | undefined;
  #next = 1;

  constructor(kind: "pi" | "omp", home: string, env: Record<string, string> = {}, copies = 1) {
    this.kind = kind;
    this.ctx = {
      cwd: "/work/shop",
      sessionManager: { getSessionId: () => "s1" },
      ...(kind === "pi" && { signal: this.abort.signal }),
      ...(kind === "omp" && {
        agent: { kind: "main" },
        resolveToolApproval: (id: string, answer: string) => ((this.#approved = `${id}:${answer}`), true),
      }),
    };
    const api: any = {
      on: (event: string, handler: Handler) => {
        this.#handlers.set(event, [...(this.#handlers.get(event) ?? []), handler]);
      },
      ...(kind === "omp" && { pi: { VERSION: "19.8.9" } }),
    };
    const before = { ...process.env };
    Object.assign(process.env, { LATCH_HOME: home, ...env });
    for (let i = 0; i < copies; i++) latch(api);
    for (const key of ["LATCH_HOME", ...Object.keys(env)]) {
      if (before[key] === undefined) delete process.env[key];
      else process.env[key] = before[key];
    }
  }

  async emit(type: string, fields: object = {}): Promise<any[]> {
    const event = { type, ...fields };
    const results = [];
    for (const handler of this.#handlers.get(type) ?? []) results.push(await handler(event, this.ctx));
    return results;
  }

  async run(toolName: string, input: any): Promise<Ran> {
    const toolCallId = `call_${this.#next++}`;
    let results: any[];
    try {
      const timeout = new Promise<never>((_, reject) => {
        if (this.kind === "omp") setTimeout(() => reject(new Error("handler timed out")), this.toolCallTimeoutMs).unref();
      });
      results = await Promise.race([this.emit("tool_call", { toolName, toolCallId, input }), timeout]);
    } catch (error) {
      return { error: `Extension failed, blocking execution: ${(error as Error).message}` };
    }
    const block = results.find((result) => result?.block);
    if (block) return { error: block.reason };
    const final = this.kind === "omp" ? (results.findLast((result) => result?.input)?.input ?? input) : input;
    let prompted = false;
    if (this.kind === "omp" && this.approvals) {
      this.#approved = undefined;
      const approvalId = `approval_${toolCallId}`;
      await this.emit("tool_approval_requested", { approvalId, toolCallId, toolName, answerable: true, safetyChecks: false });
      prompted = this.#approved !== `${approvalId}:once`;
    }
    await this.emit("tool_execution_end", { toolCallId, toolName });
    return { input: final, ...(this.kind === "omp" && { prompted }) };
  }
}

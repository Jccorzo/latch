import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { claimOnce } from "@latch/client";
import { blocked, Session } from "./session.ts";
import { OMP_NOT_GATED, OMP_TOOLS, toAction } from "./tools.ts";

/**
 * omp stops waiting for a handler after 30 seconds and then blocks the call,
 * so Latch has to give up before that. The README says how to raise both.
 */
const GATE_TIMEOUT_MS = 25 * 1000;

/** Tools whose arguments omp shows to extensions in another form than it runs them with. */
const NOT_EDITABLE: ReadonlySet<string> = new Set(["edit", "computer"]);

/** The extension for omp. */
export function startOmp(pi: ExtensionAPI): void {
  const session = new Session({ harness: "omp", version: pi.pi.VERSION, gateTimeoutMs: GATE_TIMEOUT_MS });
  const allowed = new Set<string>();

  pi.on("tool_call", async (event, ctx) => {
    if (OMP_NOT_GATED.has(event.toolName) || !claimOnce(event)) return undefined;
    const action = toAction("omp", OMP_TOOLS, event.toolName, event.input, ctx.cwd);
    // A call to `webfetch` stands for a `read`, whose arguments are other ones.
    const canEdit = !NOT_EDITABLE.has(event.toolName) && action.args === event.input;
    const decision = await session.gate(ctx, action, canEdit);
    if (decision.kind !== "allow") return blocked(decision);
    allowed.add(event.toolCallId);
    return decision.editedArgs ? { input: decision.editedArgs } : undefined;
  });

  // omp's own approval comes after `tool_call`. The user already gave it.
  pi.on("tool_approval_requested", (event, ctx) => {
    if (event.answerable && !event.safetyChecks && allowed.has(event.toolCallId)) {
      ctx.resolveToolApproval(event.approvalId, "once");
    }
  });
  pi.on("tool_execution_end", (event) => void allowed.delete(event.toolCallId));

  pi.on("agent_start", () => session.started());
  pi.on("agent_end", (event, ctx) => {
    session.ended(event.messages);
    allowed.clear();
    // Subagents report to the agent that started them, not to the user.
    if (!event.willContinue) session.settled(ctx, ctx.agent.kind === "main" && claimOnce(event));
  });
  pi.on("session_shutdown", () => session.shutdown());
}

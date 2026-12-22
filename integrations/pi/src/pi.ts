import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { claimOnce, EDIT_NOT_APPLIED, replaceContent } from "@latch/client";
import { blocked, Session } from "./session.ts";
import { PI_NOT_GATED, PI_TOOLS, toAction } from "./tools.ts";

/** Pi sets no limit for handlers. Ten minutes is also what the Claude Code adapter waits. */
const GATE_TIMEOUT_MS = 10 * 60 * 1000;

/** The extension for Pi. */
export function startPi(pi: ExtensionAPI): void {
  const session = new Session({ harness: "pi", gateTimeoutMs: GATE_TIMEOUT_MS });

  pi.on("tool_call", async (event, ctx) => {
    if (PI_NOT_GATED.has(event.toolName) || !claimOnce(event)) return undefined;
    const action = toAction("pi", PI_TOOLS, event.toolName, event.input, ctx.cwd);
    const decision = await session.gate(ctx, action, true, ctx.signal);
    // Pi runs the call with the object in the event, so it is changed in place.
    if (decision.kind === "allow" && decision.editedArgs && !replaceContent(event.input, decision.editedArgs)) {
      return { block: true, reason: EDIT_NOT_APPLIED };
    }
    return blocked(decision);
  });

  pi.on("agent_start", () => session.started());
  pi.on("agent_end", (event) => session.ended(event.messages));
  // Pi can go on by itself after `agent_end`. This event is the real end.
  pi.on("agent_settled", (event, ctx) => session.settled(ctx, claimOnce(event), event.aborted));
  pi.on("session_shutdown", () => session.shutdown());
}
